"""Tests for correlation/report/cli/mcp_server. No network.

Teammate modules (sites/engine/email_engine) are replaced with fakes
injected via sys.modules inside the tests only — no teammate files
are created or required.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from grim_hunter import cli, mcp_server  # noqa: E402
from grim_hunter.correlation import build_report  # noqa: E402
from grim_hunter.report import render_csv, render_html, terminal_summary  # noqa: E402


def _result(site="GitHub", status="found", category="dev", url=None):
    return {
        "site": site,
        "category": category,
        "url": url or f"https://{site.lower()}.example/mirza",
        "status": status,
        "http_status": 200 if status == "found" else 404,
        "confidence": 0.95,
        "detail": "ok",
    }


def _email_result(**overrides):
    result = {
        "email": "mirza@example.com",
        "valid": True,
        "domain": "example.com",
        "disposable": False,
        "mx": True,
        "spf": True,
        "dmarc": True,
        "gravatar": None,
        "username_candidates": ["mirza", "mirza_dev"],
        "github": None,
        "breaches": {
            "status": "ok",
            "items": [
                {"name": "LaterBreach", "date": "2023-05-01",
                 "data_classes": ["Passwords"], "pwn_count": 1000},
                {"name": "EarlyBreach", "date": "2019-01-15",
                 "data_classes": ["Email addresses"], "pwn_count": 500},
            ],
        },
        "pastes": [],
        "risk_score": 60,
        "risk_reasons": ["Email found in breaches"],
    }
    result.update(overrides)
    return result


def _fake_modules():
    sites = types.ModuleType("grim_hunter.sites")
    sites.load_sites = lambda: [
        {"name": "GitHub", "category": "dev", "url": "https://github.com/{}",
         "method": "GET"},
        {"name": "Reddit", "category": "social", "url": "https://reddit.com/user/{}",
         "method": "GET"},
    ]
    sites.filter_sites = lambda all_sites, cats: [
        s for s in all_sites if not cats or s["category"] in cats
    ]

    engine = types.ModuleType("grim_hunter.engine")
    engine.validate_username = lambda u: bool(u) and all(
        c.isalnum() or c in "_.-" for c in u
    )
    engine.generate_variants = lambda u: [u]
    calls = []

    def check_username(username, site_list, categories=None, workers=20,
                       timeout=8.0, variants=False):
        calls.append({"username": username, "categories": categories,
                      "workers": workers, "variants": variants})
        return [_result("GitHub", "found"), _result("Reddit", "not_found", "social")]

    engine.check_username = check_username
    engine.calls = calls

    email_engine = types.ModuleType("grim_hunter.email_engine")
    email_engine.validate_email = lambda e: "@" in e and "." in e.split("@")[-1]
    seen = {}

    def analyze_email(email, hibp_key=None):
        seen["email"] = email
        seen["hibp_key"] = hibp_key
        return _email_result(email=email)

    email_engine.analyze_email = analyze_email
    email_engine.seen = seen

    return {
        "grim_hunter.sites": sites,
        "grim_hunter.engine": engine,
        "grim_hunter.email_engine": email_engine,
    }


class CorrelationTests(unittest.TestCase):
    def test_summary_counts_and_linked(self):
        report = build_report(
            username="mirza",
            username_results=[
                _result("GitHub", "found"),
                _result("Reddit", "not_found", "social"),
                _result("X", "blocked", "social"),
                _result("Y", "unknown", "social"),
            ],
        )
        self.assertEqual(report["identity"], {"username": "mirza", "email": None})
        self.assertEqual(
            report["summary"],
            {"checked": 4, "found": 1, "not_found": 1, "unknown": 1,
             "blocked": 1, "breach_count": 0},
        )
        self.assertEqual([p["site"] for p in report["linked_profiles"]], ["GitHub"])
        self.assertIn("T", report["generated_at"])  # ISO timestamp

    def test_breach_timeline_sorted_by_date(self):
        report = build_report(email_result=_email_result())
        self.assertEqual(
            [b["name"] for b in report["breach_timeline"]],
            ["EarlyBreach", "LaterBreach"],
        )
        self.assertEqual(report["summary"]["breach_count"], 2)
        self.assertEqual(report["identity"]["email"], "mirza@example.com")

    def test_risk_combines_email_and_exposure_capped(self):
        many = [_result(f"Site{i}", "found") for i in range(30)]
        report = build_report(username="mirza", username_results=many,
                              email_result=_email_result(risk_score=90))
        self.assertEqual(report["risk_score"], 100)  # capped, not 90+40
        self.assertTrue(any("public profile" in r for r in report["risk_reasons"]))
        self.assertTrue(any("Email risk" in r for r in report["risk_reasons"]))

    def test_risk_exposure_only_and_empty(self):
        found5 = [_result(f"S{i}", "found") for i in range(5)]
        self.assertEqual(build_report(username_results=found5)["risk_score"], 20)
        empty = build_report()
        self.assertEqual(empty["risk_score"], 0)
        self.assertEqual(empty["summary"]["checked"], 0)


class ReportTests(unittest.TestCase):
    def test_html_escapes_script_username(self):
        evil = "<script>alert(1)</script>"
        report = build_report(
            username=evil,
            username_results=[_result(evil, "found", url="javascript:alert(1)")],
            email_result=_email_result(email=f"{evil}@example.com"),
        )
        page = render_html(report)
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn('href="javascript:', page)
        self.assertIn("GRIM OSINT HUNTER", page)
        self.assertIn("<style>", page)  # self-contained inline CSS

    def test_csv_header_and_rows(self):
        text = render_csv([_result("GitHub", "found"),
                           _result("Reddit", "not_found", "social")])
        lines = text.strip().splitlines()
        self.assertEqual(
            lines[0], "site,category,url,status,http_status,confidence,detail"
        )
        self.assertEqual(len(lines), 3)
        self.assertIn("GitHub,dev,", lines[1])
        self.assertIn("not_found", lines[2])
        self.assertEqual(len(render_csv(None).strip().splitlines()), 1)

    def test_terminal_summary(self):
        report = build_report(username="mirza",
                              username_results=[_result()],
                              email_result=_email_result())
        text = terminal_summary(report)
        self.assertIn("mirza", text)
        self.assertIn("GitHub", text)
        self.assertIn("EarlyBreach", text)
        self.assertIn("Risk score:", text)


class CliTests(unittest.TestCase):
    def _run(self, argv, fakes=None, env=None):
        fakes = fakes if fakes is not None else _fake_modules()
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(sys.modules, fakes), \
                mock.patch.dict(os.environ, env or {}), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue(), fakes

    def test_sites_list(self):
        code, out, _, _ = self._run(["sites", "--list"])
        self.assertEqual(code, 0)
        self.assertIn("Total sites: 2", out)
        self.assertIn("GitHub", out)

    def test_sites_categories(self):
        code, out, _, _ = self._run(["sites", "--categories"])
        self.assertEqual(code, 0)
        self.assertIn("dev: 1", out)
        self.assertIn("social: 1", out)

    def test_invalid_email_exit_2(self):
        code, _, err, _ = self._run(["email", "not-an-email"])
        self.assertEqual(code, 2)
        self.assertIn("invalid email", err)

    def test_invalid_username_exit_2(self):
        code, _, _, _ = self._run(["username", "bad name!"])
        self.assertEqual(code, 2)

    def test_username_json_report_and_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path = str(Path(tmp) / "out.html")
            csv_path = str(Path(tmp) / "out.csv")
            code, out, _, fakes = self._run([
                "username", "mirza", "--categories", "dev,social",
                "--variants", "--workers", "5", "--json",
                "--report", html_path, "--csv", csv_path,
            ])
            self.assertEqual(code, 0)
            payload = json.loads(out)  # stdout is pure JSON
            self.assertEqual(payload["identity"]["username"], "mirza")
            self.assertEqual(payload["summary"]["found"], 1)
            self.assertIn("GRIM OSINT HUNTER", Path(html_path).read_text())
            self.assertIn("site,category", Path(csv_path).read_text())
            call = fakes["grim_hunter.engine"].calls[0]
            self.assertEqual(call["categories"], ["dev", "social"])
            self.assertTrue(call["variants"])
            self.assertEqual(call["workers"], 5)

    def test_email_json_uses_env_key_never_prints_it(self):
        code, out, err, fakes = self._run(
            ["email", "mirza@example.com", "--json"],
            env={"HIBP_API_KEY": "secret-key-123"},
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            fakes["grim_hunter.email_engine"].seen["hibp_key"], "secret-key-123"
        )
        self.assertNotIn("secret-key-123", out + err)
        self.assertEqual(json.loads(out)["summary"]["breach_count"], 2)

    def test_hunt_cross_check(self):
        code, out, _, fakes = self._run([
            "hunt", "--username", "mirza", "--email", "mirza@example.com",
            "--cross-check", "--json",
        ])
        self.assertEqual(code, 0)
        checked = [c["username"] for c in fakes["grim_hunter.engine"].calls]
        # Primary username + top candidate that differs (mirza_dev);
        # the duplicate candidate "mirza" is skipped.
        self.assertEqual(checked, ["mirza", "mirza_dev"])
        self.assertEqual(json.loads(out)["identity"]["email"], "mirza@example.com")

    def test_hunt_requires_target(self):
        code, _, _, _ = self._run(["hunt"])
        self.assertEqual(code, 2)


class McpTests(unittest.TestCase):
    def _serve(self, messages, **deps):
        stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
        stdout = io.StringIO()
        mcp_server.serve(stdin, stdout, **deps)
        return [json.loads(line) for line in stdout.getvalue().splitlines()]

    def test_initialize_list_call_and_unknown(self):
        fakes = _fake_modules()
        replies = self._serve(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "list_sites", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 4, "method": "no/such/method"},
            ],
            load_sites_fn=fakes["grim_hunter.sites"].load_sites,
            check_username_fn=fakes["grim_hunter.engine"].check_username,
            analyze_email_fn=fakes["grim_hunter.email_engine"].analyze_email,
        )
        # Notification produced no reply: 5 messages -> 4 replies.
        self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4])

        init = replies[0]["result"]
        self.assertEqual(init["protocolVersion"], "2024-11-05")
        self.assertEqual(init["serverInfo"],
                         {"name": "grim-osint-hunter", "version": "1.0.0"})
        self.assertIn("tools", init["capabilities"])

        tools = replies[1]["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["hunt_username", "hunt_email", "list_sites"])
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
        self.assertEqual(
            tools[0]["inputSchema"]["required"], ["username"]
        )

        content = replies[2]["result"]["content"]
        self.assertEqual(content[0]["type"], "text")
        payload = json.loads(content[0]["text"])
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["sites"][0]["name"], "GitHub")

        self.assertEqual(replies[3]["error"]["code"], -32601)

    def test_tools_call_hunt_username_and_email(self):
        fakes = _fake_modules()
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": "top-secret"}):
            replies = self._serve(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "hunt_username",
                                "arguments": {"username": "mirza",
                                              "categories": ["dev"]}}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "hunt_email",
                                "arguments": {"email": "mirza@example.com"}}},
                ],
                load_sites_fn=fakes["grim_hunter.sites"].load_sites,
                check_username_fn=fakes["grim_hunter.engine"].check_username,
                analyze_email_fn=fakes["grim_hunter.email_engine"].analyze_email,
            )
        user_payload = json.loads(replies[0]["result"]["content"][0]["text"])
        self.assertEqual(user_payload["summary"]["found"], 1)
        email_text = replies[1]["result"]["content"][0]["text"]
        self.assertEqual(json.loads(email_text)["summary"]["breach_count"], 2)
        self.assertNotIn("top-secret", email_text)  # key never exposed

    def test_parse_error_and_unknown_tool(self):
        stdout = io.StringIO()
        mcp_server.serve(io.StringIO("not json\n"), stdout)
        reply = json.loads(stdout.getvalue())
        self.assertEqual(reply["error"]["code"], -32700)

        replies = self._serve([
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
             "params": {"name": "nope", "arguments": {}}},
        ])
        self.assertTrue(replies[0]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
