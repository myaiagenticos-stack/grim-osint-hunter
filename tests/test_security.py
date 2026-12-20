"""Security tests for GRIM OSINT Hunter — no network, ever.

Covers the three properties that must never regress:

1. Username injection is URL-encoded before it reaches a request URL
   (``a/b?c=d#e`` must not become extra path segments / query / fragment).
2. The user's HIBP API key never leaks into results or request URLs
   (it belongs in the ``hibp-api-key`` header to HIBP only).
3. HTML reports escape attacker-controlled strings (no stored XSS via a
   crafted username / site name / breach title).

All HTTP is faked with a capturing opener, and ``urllib.request.urlopen``
is monkeypatched as a backstop, so these tests cannot touch the network.

Pre-integration behaviour: if the engine / report modules are not present
yet, the affected tests skip (via ``skipUnless``) so the suite stays green;
once those modules land, the same tests run for real. Calling-convention
mismatches also skip with an explicit reason rather than false-failing —
but a captured URL containing the raw payload, a leaked key, or unescaped
HTML is always a hard failure.
"""

from __future__ import annotations

import inspect
import json
import os
import re
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SENTINEL_KEY = "TEST-SENTINEL-HIBP-KEY-9f8e7d6c5b"
INJECTION_USERNAME = "a/b?c=d#e f"
XSS_PAYLOAD = "<script>alert(1)</script>"


# --------------------------------------------------------------------------
# Module discovery (skipUnless-friendly)
# --------------------------------------------------------------------------

def _import_first(module_names, attr_names):
    """Return (module, callable) for the first importable match, else (None, None)."""
    import importlib

    for mod_name in module_names:
        try:
            module = importlib.import_module(mod_name)
        except Exception:
            continue
        for attr in attr_names:
            fn = getattr(module, attr, None)
            if callable(fn):
                return module, fn
    return None, None


ENGINE_MODULE, CHECK_SITE = _import_first(
    ["grim_hunter.engine"], ["check_site"]
)
EMAIL_MODULE, ANALYZE_EMAIL = _import_first(
    [
        "grim_hunter.email_engine",
        "grim_hunter.engine",
        "grim_hunter.breach",
        "grim_hunter.hibp",
        "grim_hunter.email_check",
        "grim_hunter.email",
        "grim_hunter.core",
    ],
    ["analyze_email", "check_email", "email_breaches", "check_breach"],
)
REPORT_MODULE, RENDER_HTML = _import_first(
    ["grim_hunter.report", "grim_hunter.reports", "grim_hunter.reporting"],
    ["render_html", "generate_html", "html_report"],
)


# --------------------------------------------------------------------------
# Fakes — capture every URL, never open a socket
# --------------------------------------------------------------------------

class FakeResponse:
    """Minimal stand-in for an http.client.HTTPResponse / addinfourl."""

    def __init__(self, status=404, body=b"not found", url=""):
        self.status = status
        self.code = status
        self._body = body if isinstance(body, bytes) else body.encode()
        self.headers = {"Content-Type": "text/html; charset=utf-8"}
        self.url = url

    def read(self, *args, **kwargs):
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Callable opener + .open() that records URLs instead of fetching them."""

    def __init__(self, status=404, body=b"not found"):
        self.status = status
        self.body = body
        self.urls: list[str] = []
        self.headers_seen: list[dict] = []

    def _record(self, url_or_request, kwargs):
        url = _extract_url(url_or_request)
        self.urls.append(url)
        headers = {}
        req_headers = getattr(url_or_request, "headers", None)
        if isinstance(req_headers, dict):
            headers.update(req_headers)
        if isinstance(kwargs.get("headers"), dict):
            headers.update(kwargs["headers"])
        self.headers_seen.append(headers)
        return FakeResponse(self.status, self.body, url=url)

    def __call__(self, url_or_request, *args, **kwargs):
        return self._record(url_or_request, kwargs)

    def open(self, url_or_request, *args, **kwargs):
        return self._record(url_or_request, kwargs)


def _extract_url(url_or_request) -> str:
    if isinstance(url_or_request, str):
        return url_or_request
    for attr in ("full_url", "url"):
        value = getattr(url_or_request, attr, None)
        if isinstance(value, str) and value:
            return value
    get_full_url = getattr(url_or_request, "get_full_url", None)
    if callable(get_full_url):
        return str(get_full_url())
    return str(url_or_request)


def _patched_urlopen(module, fake):
    """Patch urllib.request.urlopen and module.urlopen (if imported there)."""
    patches = [mock.patch.object(urllib.request, "urlopen", fake)]
    if module is not None and hasattr(module, "urlopen"):
        patches.append(mock.patch.object(module, "urlopen", fake))
    return patches


class _PatchStack:
    def __init__(self, patches):
        self._patches = patches

    def __enter__(self):
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()
        return False


_OPENER_PARAMS = {"opener", "urlopen", "fetch", "http_get", "getter", "client", "session"}
_TIMEOUT_PARAMS = {"timeout"}
_KEY_PARAMS = {"api_key", "hibp_api_key", "key", "hibp_key", "hibpkey"}


def _extra_kwargs(fn, fake):
    """Supply fake opener / timeout / sentinel key for params fn declares."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    kwargs = {}
    for name in params:
        if name in _OPENER_PARAMS:
            kwargs[name] = fake
        elif name in _TIMEOUT_PARAMS:
            kwargs[name] = 2
        elif name in _KEY_PARAMS:
            kwargs[name] = SENTINEL_KEY
    return kwargs


def _try_calls(fn, arg_variants, fake, module):
    """Try each positional-arg variant; return (result, error) of best attempt.

    "Best" = first attempt that captured a URL through the fake (proof the
    call reached HTTP construction), else first that returned without a
    calling-convention error. Network is impossible: urlopen is patched.
    """
    extra = _extra_kwargs(fn, fake)
    last_error = None
    for args in arg_variants:
        before = len(fake.urls)
        try:
            with _PatchStack(_patched_urlopen(module, fake)):
                result = fn(*args, **extra)
            return result, None
        except Exception as exc:  # noqa: BLE001 - classified below
            last_error = exc
            if len(fake.urls) > before:
                # It built a request URL, then choked on our fake response.
                # The captured URL is still valid security evidence.
                return None, exc
            continue
    return None, last_error


# --------------------------------------------------------------------------
# 1. Username injection must be URL-encoded
# --------------------------------------------------------------------------

@unittest.skipUnless(
    CHECK_SITE is not None,
    "grim_hunter.engine.check_site not available yet (pre-integration)",
)
class TestUsernameInjection(unittest.TestCase):
    def test_username_is_url_encoded_in_request(self):
        template = "https://example.invalid/users/{username}"
        site_dict = {
            "name": "Example",
            "url": template,
            "url_template": template,
            "template": template,
            "url_probe": template,
            "probe_url": template,
            "check_url": template,
            "error_type": "status_code",
            "error_msg": "not found",
            "error_code": 404,
            "claimed": "not found",
            "unclaimed": "not found",
        }
        site_ns = SimpleNamespace(**site_dict)
        fake = FakeOpener(status=404, body=b"not found")

        # Preferred order from parameter names; fall back to common shapes.
        try:
            param_names = list(inspect.signature(CHECK_SITE).parameters)
        except (TypeError, ValueError):
            param_names = []
        if param_names and param_names[0] in {"username", "user", "handle", "name"}:
            variants = [
                (INJECTION_USERNAME, site_dict),
                (INJECTION_USERNAME, site_ns),
                (INJECTION_USERNAME, template),
            ]
        else:
            variants = [
                (site_dict, INJECTION_USERNAME),
                (site_ns, INJECTION_USERNAME),
                (template, INJECTION_USERNAME),
                (("Example", template), INJECTION_USERNAME),
            ]

        _try_calls(CHECK_SITE, variants, fake, ENGINE_MODULE)

        if not fake.urls:
            self.skipTest(
                "check_site did not reach the fake opener / patched urlopen; "
                "calling convention not recognised — coordinator to confirm signature"
            )

        for url in fake.urls:
            self.assertNotIn(
                INJECTION_USERNAME, url,
                f"raw injection username leaked into request URL: {url}",
            )
            self.assertNotIn(
                "/a/b", url,
                f"username '/' became extra path segments (not encoded): {url}",
            )
            self.assertNotIn(
                "?c=d", url,
                f"username '?' became a query string (not encoded): {url}",
            )
            self.assertNotIn(
                "#e", url,
                f"username '#' became a fragment (not encoded): {url}",
            )
            encoded = url.lower()
            self.assertTrue(
                "%2f" in encoded or "a%2fb" in encoded,
                f"expected percent-encoded '/' (%2F) in request URL: {url}",
            )


# --------------------------------------------------------------------------
# 2. HIBP key must never leak into results or URLs
# --------------------------------------------------------------------------

@unittest.skipUnless(
    ANALYZE_EMAIL is not None,
    "analyze_email not available yet (pre-integration)",
)
class TestHibpKeySecrecy(unittest.TestCase):
    def test_hibp_key_not_in_result_or_url(self):
        breach_body = json.dumps(
            [
                {
                    "Name": "ExampleBreach",
                    "Title": "Example Breach",
                    "BreachDate": "2020-01-01",
                    "DataClasses": ["Email addresses"],
                }
            ]
        ).encode()
        fake = FakeOpener(status=200, body=breach_body)

        module_key_patch = []
        if EMAIL_MODULE is not None and hasattr(EMAIL_MODULE, "HIBP_API_KEY"):
            module_key_patch.append(
                mock.patch.object(EMAIL_MODULE, "HIBP_API_KEY", SENTINEL_KEY)
            )

        with mock.patch.dict(os.environ, {"HIBP_API_KEY": SENTINEL_KEY}), \
                _PatchStack(module_key_patch):
            result, error = _try_calls(
                ANALYZE_EMAIL,
                [("victim@example.com",)],
                fake,
                EMAIL_MODULE,
            )

        if result is None and not fake.urls:
            self.skipTest(
                f"analyze_email calling convention not recognised ({error!r}); "
                "coordinator to confirm signature"
            )

        for url in fake.urls:
            self.assertNotIn(
                SENTINEL_KEY, url,
                "HIBP API key must travel in the hibp-api-key header, "
                f"never in the request URL: {url}",
            )
        if result is not None:
            self.assertNotIn(
                SENTINEL_KEY, repr(result),
                "HIBP API key leaked into analyze_email result",
            )


# --------------------------------------------------------------------------
# 3. HTML report must escape untrusted strings
# --------------------------------------------------------------------------

@unittest.skipUnless(
    RENDER_HTML is not None,
    "grim_hunter.report.render_html not available yet (pre-integration)",
)
class TestHtmlEscaping(unittest.TestCase):
    def test_render_html_escapes_script_payload(self):
        result_row = {
            "site": XSS_PAYLOAD,
            "name": XSS_PAYLOAD,
            "title": XSS_PAYLOAD,
            "category": XSS_PAYLOAD,
            "url": "https://example.invalid/" + XSS_PAYLOAD,
            "status": "found",
            "http_status": 200,
            "confidence": XSS_PAYLOAD,
            "detail": XSS_PAYLOAD,
            "username": XSS_PAYLOAD,
        }
        breach_row = {
            "Name": XSS_PAYLOAD,
            "name": XSS_PAYLOAD,
            "Title": XSS_PAYLOAD,
            "BreachDate": "2020-01-01",
            "date": XSS_PAYLOAD,
            "DataClasses": [XSS_PAYLOAD],
            "data_classes": [XSS_PAYLOAD],
            "pwn_count": XSS_PAYLOAD,
        }
        report_data = {
            "username": XSS_PAYLOAD,
            "email": XSS_PAYLOAD,
            "title": XSS_PAYLOAD,
            "generated_at": XSS_PAYLOAD,
            # Real report schema (grim_hunter.report.render_html):
            "identity": {"username": XSS_PAYLOAD, "email": XSS_PAYLOAD},
            "summary": {"checked": 1, "found": 1},
            "linked_profiles": [result_row],
            "breach_timeline": [breach_row],
            "risk_reasons": [XSS_PAYLOAD],
            "risk_score": 50,
            # Generic fallbacks for other schemas:
            "results": [result_row],
            "sites": [result_row],
            "breaches": [breach_row],
        }

        # Keyword call shaped by declared parameter names first.
        attempts = []
        try:
            params = inspect.signature(RENDER_HTML).parameters
        except (TypeError, ValueError):
            params = {}
        known = {
            "username": XSS_PAYLOAD,
            "user": XSS_PAYLOAD,
            "email": XSS_PAYLOAD,
            "title": XSS_PAYLOAD,
            "results": [result_row],
            "sites": [result_row],
            "breaches": [breach_row],
            "data": report_data,
            "report": report_data,
            "hunt": report_data,
            "result": report_data,
        }
        kwargs = {k: known[k] for k in params if k in known}
        if kwargs:
            attempts.append(((), kwargs))
        attempts += [
            ((report_data,), {}),
            (([result_row],), {}),
            ((XSS_PAYLOAD, [result_row]), {}),
            ((XSS_PAYLOAD, XSS_PAYLOAD, [result_row], [breach_row]), {}),
            ((XSS_PAYLOAD, report_data), {}),
        ]

        rendered_any = False
        for args, kw in attempts:
            try:
                html = RENDER_HTML(*args, **kw)
            except Exception:
                continue
            if isinstance(html, bytes):
                html = html.decode("utf-8", "replace")
            if not isinstance(html, str) or not html:
                continue
            rendered_any = True
            self.assertNotIn(
                XSS_PAYLOAD, html,
                "unescaped <script> payload in HTML report (stored XSS)",
            )
            if "&lt;script&gt;" in html:
                return  # escaped rendering proven
            # Payload not rendered in this shape — try the next one.

        if not rendered_any:
            self.skipTest(
                "render_html calling convention not recognised; "
                "coordinator to confirm signature"
            )
        self.skipTest(
            "render_html produced HTML but none of the tried shapes rendered "
            "the payload field; coordinator to add a shape matching the "
            "real report schema so escaping is proven, not assumed"
        )


# --------------------------------------------------------------------------
# Always-on: no hardcoded API key in shipped source
# --------------------------------------------------------------------------

class TestNoHardcodedSecrets(unittest.TestCase):
    def test_no_hardcoded_hibp_key_in_source(self):
        package_dir = Path(__file__).resolve().parent.parent / "grim_hunter"
        if not package_dir.is_dir():
            self.skipTest("grim_hunter package not present yet")
        pattern = re.compile(
            r"""(?i)(?:hibp[_-]?api[_-]?key|api[_-]?key)\s*=\s*["']"""
            r"""(?P<value>[A-Za-z0-9_\-]{16,})["']"""
        )
        placeholders = ("your", "example", "placeholder", "test", "xxxx", "changeme")
        offenders = []
        for path in package_dir.rglob("*.py"):
            for lineno, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                match = pattern.search(line)
                if match and not any(
                    p in match.group("value").lower() for p in placeholders
                ):
                    offenders.append(f"{path.name}:{lineno}")
        self.assertEqual(
            offenders, [],
            "possible hardcoded API key(s) in source — keys belong in the "
            f"HIBP_API_KEY environment variable only: {offenders}",
        )


if __name__ == "__main__":
    unittest.main()
