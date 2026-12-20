"""Offline unit tests for grim_hunter.email_engine — NO network access.

All HTTP goes through a fake opener routed by URL; all DNS through a fake
resolver (plus a synthetic-packet test of the real DNS parser).
"""

import hashlib
import io
import json
import os
import struct
import sys
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from grim_hunter import email_engine  # noqa: E402
from grim_hunter.email_engine import analyze_email, validate_email  # noqa: E402

TEST_KEY = "test-hibp-key-DO-NOT-LEAK-0123456789"


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None):
        self.status = status
        self._body = body if isinstance(body, bytes) else str(body).encode()
        self.headers = headers or {}

    def getcode(self):
        return self.status

    def read(self):
        return self._body

    def close(self):
        pass


def http_error(url, code, retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return urllib.error.HTTPError(url, code, f"HTTP {code}", headers,
                                  io.BytesIO(b""))


class FakeOpener:
    """Routes by URL substring; values are FakeResponse / Exception / callable."""

    def __init__(self, routes=None, default=None):
        self.routes = routes or []
        self.default = default if default is not None else FakeResponse(404)
        self.requests = []          # list of (url, request, timeout)

    def __call__(self, request, timeout):
        url = request.full_url
        self.requests.append((url, request, timeout))
        for needle, outcome in self.routes:
            if needle in url:
                if callable(outcome) and not isinstance(outcome, FakeResponse):
                    outcome = outcome(url, request)
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome
        if isinstance(self.default, Exception):
            raise self.default
        return self.default

    def urls(self):
        return [url for url, _req, _t in self.requests]

    def count(self, needle):
        return sum(1 for url in self.urls() if needle in url)


def fake_dns(mx=None, txt=None, dmarc=None):
    """dns_resolver(name, record_type) fake."""
    def resolver(name, record_type):
        if record_type == "MX":
            return list(mx or [])
        if record_type == "TXT" and name.startswith("_dmarc."):
            return list(dmarc or [])
        if record_type == "TXT":
            return list(txt or [])
        return []
    return resolver


GOOD_DNS = fake_dns(
    mx=["20 mail2.example.com.", "10 mail1.example.com."],
    txt=["google-site-verification=abc", '"v=spf1 include:_spf.example.com -all"'],
    dmarc=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
)

BREACH_PAYLOAD = [
    {
        "Name": "ExampleBreach",
        "Title": "Example",
        "Domain": "example.com",
        "BreachDate": "2021-03-04",
        "PwnCount": 123456,
        "DataClasses": ["Email addresses", "Passwords"],
        "IsVerified": True,
        "IsSensitive": False,
        "Description": "must never be returned",
    },
    {
        "Name": "SecondBreach",
        "Domain": "second.example",
        "BreachDate": "2023-01-01",
        "PwnCount": 42,
        "DataClasses": ["Email addresses", "Credit cards"],
        "IsVerified": False,
    },
]

PASTE_PAYLOAD = [
    {"Source": "Pastebin", "Id": "abc123", "Date": "2022-06-01T00:00:00Z",
     "EmailCount": 99},
]


def happy_opener():
    return FakeOpener(routes=[
        ("gravatar.com/avatar/", FakeResponse(200, b"png")),
        ("api.github.com/search/users", FakeResponse(200, json.dumps({
            "total_count": 1,
            "items": [{"login": "johndoe",
                       "html_url": "https://github.com/johndoe",
                       "id": 7}],
        }))),
        ("breachedaccount/", FakeResponse(200, json.dumps(BREACH_PAYLOAD))),
        ("pasteaccount/", FakeResponse(200, json.dumps(PASTE_PAYLOAD))),
    ])


# ---------------------------------------------------------------------------
# Validation / candidates / disposable
# ---------------------------------------------------------------------------

class ValidateEmailTests(unittest.TestCase):
    def test_valid(self):
        for email in [
            "john.doe@example.com",
            "john+tag@sub.example.co.uk",
            "a@b.io",
            "john_doe-99@example-domain.org",
            "JOHN.DOE@EXAMPLE.COM",
        ]:
            self.assertTrue(validate_email(email), email)

    def test_invalid(self):
        for email in [
            "", "not-an-email", "john@", "@example.com", "john@example",
            "john doe@example.com", "john@example .com", "john@@example.com",
            ".john@example.com", "john.@example.com", "jo..hn@example.com",
            "john@-example.com", "john@example-.com", "john@example.c",
            "john@example.123", "john@example..com", " john@example.com",
            "john@example.com ", "a" * 65 + "@example.com",
            "a" * 250 + "@example.com", None, 42, ["john@example.com"],
        ]:
            self.assertFalse(validate_email(email), repr(email))


class CandidateTests(unittest.TestCase):
    def test_dot_name_candidates(self):
        result = analyze_email(
            "john.doe@example.com",
            opener=FakeOpener(),
            dns_resolver=GOOD_DNS,
        )
        candidates = result["username_candidates"]
        self.assertEqual(candidates[0], "john.doe")
        for expected in ("john", "doe", "johndoe", "john_doe", "jdoe", "johnd"):
            self.assertIn(expected, candidates)
        self.assertEqual(len(candidates), len(set(candidates)))  # deduped
        self.assertLessEqual(len(candidates), 10)

    def test_underscore_and_plus_tag(self):
        result = analyze_email(
            "jane_smith+news@example.com",
            opener=FakeOpener(), dns_resolver=GOOD_DNS,
        )
        candidates = result["username_candidates"]
        self.assertIn("jane", candidates)
        self.assertIn("smith", candidates)
        self.assertIn("janesmith", candidates)
        self.assertIn("jsmith", candidates)

    def test_single_name(self):
        result = analyze_email(
            "madonna@example.com", opener=FakeOpener(), dns_resolver=GOOD_DNS,
        )
        self.assertEqual(result["username_candidates"][0], "madonna")


class DisposableTests(unittest.TestCase):
    def analyze(self, email):
        return analyze_email(email, opener=FakeOpener(), dns_resolver=GOOD_DNS)

    def test_disposable_true(self):
        self.assertTrue(self.analyze("x@mailinator.com")["disposable"])
        self.assertTrue(self.analyze("x@guerrillamail.com")["disposable"])
        self.assertTrue(self.analyze("x@sub.mailinator.com")["disposable"])

    def test_disposable_false(self):
        self.assertFalse(self.analyze("x@example.com")["disposable"])
        self.assertFalse(self.analyze("x@gmail.com")["disposable"])

    def test_bundled_list_size(self):
        path = (Path(email_engine.__file__).parent
                / "data" / "disposable_domains.json")
        domains = json.loads(path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(domains), 100)
        self.assertEqual(len(domains), len(set(domains)))
        self.assertIn("mailinator.com", domains)


# ---------------------------------------------------------------------------
# Full analysis paths
# ---------------------------------------------------------------------------

class AnalyzeHappyPathTests(unittest.TestCase):
    def setUp(self):
        self.opener = happy_opener()
        self.result = analyze_email(
            "  John.Doe@Example.COM ",
            hibp_key=TEST_KEY,
            opener=self.opener,
            dns_resolver=GOOD_DNS,
        )

    def test_core_fields(self):
        r = self.result
        self.assertEqual(r["email"], "john.doe@example.com")
        self.assertTrue(r["valid"])
        self.assertEqual(r["local"], "john.doe")
        self.assertEqual(r["domain"], "example.com")
        self.assertFalse(r["disposable"])

    def test_dns_fields_mx_sorted_by_preference(self):
        r = self.result
        self.assertEqual(r["mx"], ["mail1.example.com", "mail2.example.com"])
        self.assertEqual(r["spf"], "v=spf1 include:_spf.example.com -all")
        self.assertTrue(r["dmarc"].startswith("v=DMARC1"))

    def test_gravatar_exists(self):
        digest = hashlib.md5(b"john.doe@example.com").hexdigest()
        self.assertEqual(self.result["gravatar"], {
            "exists": True,
            "profile_url": f"https://www.gravatar.com/{digest}",
            "hash": digest,
        })
        self.assertTrue(any(
            f"gravatar.com/avatar/{digest}?d=404" in url
            for url in self.opener.urls()))

    def test_github(self):
        self.assertEqual(self.result["github"], {
            "searched": True,
            "users": [{"login": "johndoe",
                       "html_url": "https://github.com/johndoe"}],
        })
        github_url = next(u for u in self.opener.urls()
                          if "api.github.com" in u)
        self.assertIn("in:email", github_url)
        self.assertIn("john.doe@example.com", github_url)

    def test_breaches_metadata_only(self):
        breaches = self.result["breaches"]
        self.assertEqual(breaches["status"], "ok")
        self.assertEqual(breaches["items"][0], {
            "name": "ExampleBreach",
            "date": "2021-03-04",
            "data_classes": ["Email addresses", "Passwords"],
            "pwn_count": 123456,
            "domain": "example.com",
            "verified": True,
        })
        self.assertEqual(breaches["items"][1]["verified"], False)
        self.assertNotIn("must never be returned", str(self.result))
        self.assertNotIn("Description", str(self.result))

    def test_pastes(self):
        self.assertEqual(self.result["pastes"], {
            "status": "ok",
            "items": [{"source": "Pastebin", "id": "abc123",
                       "date": "2022-06-01T00:00:00Z", "email_count": 99}],
        })

    def test_hibp_request_shape_and_headers(self):
        hibp = [(u, req) for u, req, _t in self.opener.requests
                if "haveibeenpwned.com" in u]
        self.assertEqual(len(hibp), 2)
        breach_url, breach_req = hibp[0]
        self.assertIn("/api/v3/breachedaccount/", breach_url)
        self.assertIn("john.doe%40example.com", breach_url)
        self.assertIn("truncateResponse=false", breach_url)
        self.assertIn("/api/v3/pasteaccount/", hibp[1][0])
        for _url, req in hibp:
            self.assertEqual(req.get_header("Hibp-api-key"), TEST_KEY)
            self.assertTrue(req.get_header("User-agent"))

    def test_key_never_in_result(self):
        self.assertNotIn(TEST_KEY, str(self.result))
        self.assertNotIn(TEST_KEY, json.dumps(self.result))

    def test_risk_score_and_reasons(self):
        # 2 breaches = 20, passwords = +20, credit cards = +10, 1 paste = +5
        self.assertEqual(self.result["risk_score"], 55)
        reasons = " ".join(self.result["risk_reasons"]).lower()
        self.assertIn("breach", reasons)
        self.assertIn("passwords", reasons)
        self.assertIn("paste", reasons)


class HibpEdgeCaseTests(unittest.TestCase):
    def test_404_means_no_breaches(self):
        opener = FakeOpener(routes=[
            ("breachedaccount/",
             lambda url, req: http_error(url, 404)),
            ("pasteaccount/",
             lambda url, req: http_error(url, 404)),
        ])
        result = analyze_email("clean@example.com", hibp_key=TEST_KEY,
                               opener=opener, dns_resolver=GOOD_DNS)
        self.assertEqual(result["breaches"], {"status": "ok", "items": []})
        self.assertEqual(result["pastes"], {"status": "ok", "items": []})
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_reasons"], [])

    def test_429_rate_limited_no_hammering(self):
        opener = FakeOpener(routes=[
            ("breachedaccount/",
             lambda url, req: http_error(url, 429, retry_after=60)),
            ("pasteaccount/",
             lambda url, req: http_error(url, 429, retry_after=60)),
        ])
        result = analyze_email("x@example.com", hibp_key=TEST_KEY,
                               opener=opener, dns_resolver=GOOD_DNS)
        for section in (result["breaches"], result["pastes"]):
            self.assertEqual(section["status"], "error")
            self.assertEqual(section["items"], [])
            self.assertEqual(section["retry_after"], 60)
            self.assertIn("Retry-After", section["note"])
        # exactly one attempt per endpoint — no retry hammering
        self.assertEqual(opener.count("breachedaccount/"), 1)
        self.assertEqual(opener.count("pasteaccount/"), 1)
        self.assertNotIn(TEST_KEY, str(result))

    def test_429_returned_as_response_not_raised(self):
        opener = FakeOpener(routes=[
            ("breachedaccount/",
             FakeResponse(429, b"", headers={"Retry-After": "30"})),
            ("pasteaccount/", FakeResponse(404)),
        ])
        result = analyze_email("x@example.com", hibp_key=TEST_KEY,
                               opener=opener, dns_resolver=GOOD_DNS)
        self.assertEqual(result["breaches"]["status"], "error")
        self.assertEqual(result["breaches"]["retry_after"], 30)
        self.assertEqual(result["pastes"]["status"], "ok")

    def test_no_key_skipped_and_no_hibp_calls(self):
        opener = happy_opener()
        with mock.patch.dict(os.environ, {}, clear=True):
            result = analyze_email("x@example.com", opener=opener,
                                   dns_resolver=GOOD_DNS)
        expected_hint = ("Set HIBP_API_KEY "
                         "(get one at haveibeenpwned.com/API/Key)")
        self.assertEqual(result["breaches"], {
            "status": "skipped_no_key", "items": [], "hint": expected_hint})
        self.assertEqual(result["pastes"]["status"], "skipped_no_key")
        self.assertEqual(opener.count("haveibeenpwned.com"), 0)

    def test_key_from_environment(self):
        opener = happy_opener()
        with mock.patch.dict(os.environ, {"HIBP_API_KEY": TEST_KEY}):
            result = analyze_email("x@example.com", opener=opener,
                                   dns_resolver=GOOD_DNS)
        self.assertEqual(result["breaches"]["status"], "ok")
        self.assertNotIn(TEST_KEY, str(result))

    def test_other_http_error(self):
        opener = FakeOpener(routes=[
            ("breachedaccount/", lambda url, req: http_error(url, 500)),
            ("pasteaccount/", FakeResponse(404)),
        ])
        result = analyze_email("x@example.com", hibp_key=TEST_KEY,
                               opener=opener, dns_resolver=GOOD_DNS)
        self.assertEqual(result["breaches"]["status"], "error")
        self.assertEqual(result["breaches"]["error"], "http_500")
        self.assertNotIn(TEST_KEY, str(result))


class ExternalFailureTests(unittest.TestCase):
    def test_gravatar_404_and_github_failure(self):
        opener = FakeOpener(routes=[
            ("gravatar.com/avatar/",
             lambda url, req: http_error(url, 404)),
            ("api.github.com",
             urllib.error.URLError("no route to host")),
        ])
        result = analyze_email("nobody@example.com", opener=opener,
                               dns_resolver=GOOD_DNS)
        digest = hashlib.md5(b"nobody@example.com").hexdigest()
        self.assertEqual(result["gravatar"],
                         {"exists": False, "profile_url": None,
                          "hash": digest})
        self.assertEqual(result["github"], {"searched": False, "users": []})

    def test_github_empty_results_still_searched(self):
        opener = FakeOpener(routes=[
            ("api.github.com",
             FakeResponse(200, json.dumps({"total_count": 0, "items": []}))),
        ])
        result = analyze_email("nobody@example.com", opener=opener,
                               dns_resolver=GOOD_DNS)
        self.assertEqual(result["github"], {"searched": True, "users": []})

    def test_dns_resolver_failure_does_not_crash(self):
        def exploding_resolver(name, record_type):
            raise OSError("dns down")

        result = analyze_email("x@example.com", opener=FakeOpener(),
                               dns_resolver=exploding_resolver)
        self.assertEqual(result["mx"], [])
        self.assertIsNone(result["spf"])
        self.assertIsNone(result["dmarc"])
        self.assertEqual(result["risk_score"], 15)  # no MX
        self.assertTrue(any("MX" in r for r in result["risk_reasons"]))

    def test_no_spf_dmarc(self):
        result = analyze_email(
            "x@example.com", opener=FakeOpener(),
            dns_resolver=fake_dns(mx=["mail.example.com"],
                                  txt=["some other txt"], dmarc=[]))
        self.assertEqual(result["mx"], ["mail.example.com"])
        self.assertIsNone(result["spf"])
        self.assertIsNone(result["dmarc"])

    def test_invalid_email_makes_no_external_calls(self):
        opener = happy_opener()
        dns_calls = []

        def resolver(name, record_type):
            dns_calls.append((name, record_type))
            return []

        result = analyze_email("not an email", hibp_key=TEST_KEY,
                               opener=opener, dns_resolver=resolver)
        self.assertFalse(result["valid"])
        self.assertEqual(result["mx"], [])
        self.assertEqual(result["github"], {"searched": False, "users": []})
        self.assertFalse(result["gravatar"]["exists"])
        self.assertEqual(opener.requests, [])
        self.assertEqual(dns_calls, [])
        self.assertNotIn(TEST_KEY, str(result))


class RiskScoreTests(unittest.TestCase):
    def test_disposable_and_no_mx(self):
        result = analyze_email(
            "x@mailinator.com", opener=FakeOpener(),
            dns_resolver=fake_dns(mx=[]))
        self.assertEqual(result["risk_score"], 40)  # 25 disposable + 15 no MX
        self.assertTrue(any("Disposable" in r
                            for r in result["risk_reasons"]))

    def test_risk_capped_at_100(self):
        many_breaches = [
            {"Name": f"B{i}", "BreachDate": "2020-01-01", "PwnCount": 1,
             "DataClasses": ["Passwords", "Credit cards"],
             "Domain": "x.example", "IsVerified": True}
            for i in range(10)
        ]
        many_pastes = [
            {"Source": "Pastebin", "Id": str(i), "Date": None,
             "EmailCount": 1}
            for i in range(10)
        ]
        opener = FakeOpener(routes=[
            ("breachedaccount/",
             FakeResponse(200, json.dumps(many_breaches))),
            ("pasteaccount/", FakeResponse(200, json.dumps(many_pastes))),
        ])
        result = analyze_email("x@mailinator.com", hibp_key=TEST_KEY,
                               opener=opener, dns_resolver=fake_dns(mx=[]))
        self.assertEqual(result["risk_score"], 100)


# ---------------------------------------------------------------------------
# Real DNS parser (synthetic packets, still no network)
# ---------------------------------------------------------------------------

def build_dns_response(qname, qtype, answers):
    """answers: list of rdata bytes; owner name is a compression pointer."""
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, len(answers), 0, 0)
    question = email_engine._encode_name(qname) + struct.pack(">HH", qtype, 1)
    body = b""
    for rdata in answers:
        body += b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 300, len(rdata))
        body += rdata
    return header + question + body


class DnsParserTests(unittest.TestCase):
    def test_parse_mx_with_compression(self):
        rdata = struct.pack(">H", 10) + email_engine._encode_name(
            "mail.example.com")
        packet = build_dns_response("example.com", 15, [rdata])
        self.assertEqual(email_engine._parse_dns_response(packet, 15),
                         ["10 mail.example.com"])

    def test_parse_txt_multi_chunk(self):
        text = b"v=spf1 include:_spf.example.com -all"
        rdata = bytes([10]) + text[:10] + bytes([len(text) - 10]) + text[10:]
        packet = build_dns_response("example.com", 16, [rdata])
        self.assertEqual(email_engine._parse_dns_response(packet, 16),
                         [text.decode()])

    def test_parse_nxdomain_and_garbage(self):
        header = struct.pack(">HHHHHH", 1, 0x8183, 1, 0, 0, 0)  # NXDOMAIN
        packet = header + email_engine._encode_name("nope.example") \
            + struct.pack(">HH", 15, 1)
        self.assertEqual(email_engine._parse_dns_response(packet, 15), [])
        self.assertEqual(email_engine._parse_dns_response(b"\x00\x01", 15), [])
        self.assertEqual(
            email_engine._parse_dns_response(b"\xff" * 40, 16), [])

    def test_default_resolver_socket_failure_returns_empty(self):
        with mock.patch.object(email_engine.socket, "socket",
                               side_effect=OSError("no network")):
            self.assertEqual(
                email_engine._default_dns_resolver("example.com", "MX"), [])


if __name__ == "__main__":
    unittest.main()
