"""Unit tests for grim_hunter.engine — fake opener only, zero network."""

import io
import os
import re
import sys
import threading
import time
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from grim_hunter import engine
from grim_hunter.engine import (
    check_site,
    check_username,
    generate_variants,
    validate_username,
)

SAFE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None):
        self.status = status
        self.headers = headers or {}
        self._body = body.encode() if isinstance(body, str) else body
        self.read_sizes = []
        self.closed = False

    def getcode(self):
        return self.status

    def read(self, n=-1):
        self.read_sizes.append(n)
        if n is None or n < 0:
            return self._body
        return self._body[:n]

    def close(self):
        self.closed = True


class FakeOpener:
    """Callable opener(request, timeout); handler(url) -> response/raise."""

    def __init__(self, handler):
        self.handler = handler
        self.requests = []
        self._lock = threading.Lock()

    def __call__(self, request, timeout):
        with self._lock:
            self.requests.append((request, timeout))
        return self.handler(request.full_url)

    @property
    def urls(self):
        return [req.full_url for req, _ in self.requests]

    @property
    def call_count(self):
        return len(self.requests)


def site(name="Example", category="social", method="status", **extra):
    base = {
        "name": name,
        "category": category,
        "url": f"https://{name.lower()}.example/users/{{username}}",
        "method": method,
    }
    base.update(extra)
    return base


def http_error(url, code, body=b"", headers=None):
    return urllib.error.HTTPError(
        url, code, f"HTTP {code}", headers or {}, io.BytesIO(body)
    )


class TestValidateUsername(unittest.TestCase):
    def test_valid(self):
        for name in ("a", "john", "john.doe", "john_doe-1", "A9._-z",
                     "x" * 39, "_john", "john-", "-john"):
            self.assertTrue(validate_username(name), name)

    def test_invalid(self):
        for name in ("", "x" * 40, ".john", "john.", "jo..hn", "john doe",
                     "john/doe", "john?x=1", "../admin", "john!", "üser",
                     None, 123, ["john"]):
            self.assertFalse(validate_username(name), repr(name))


class TestGenerateVariants(unittest.TestCase):
    def test_original_first_and_separator_swaps(self):
        variants = generate_variants("john.doe")
        self.assertEqual(variants[0], "john.doe")
        for expected in ("john_doe", "john-doe", "johndoe"):
            self.assertIn(expected, variants)

    def test_underscore_and_hyphen_swaps(self):
        self.assertIn("john.doe", generate_variants("john_doe"))
        self.assertIn("john-doe", generate_variants("john_doe"))
        self.assertIn("john.doe", generate_variants("john-doe"))
        self.assertIn("john_doe", generate_variants("john-doe"))

    def test_suffix_and_prefix_variants(self):
        variants = generate_variants("john")
        for expected in ("john1", "john123", "john_official", "thejohn"):
            self.assertIn(expected, variants)

    def test_deduped_capped_and_safe(self):
        for name in ("john", "john.doe_smith-x", "a.b_c-d.e_f"):
            variants = generate_variants(name)
            self.assertEqual(len(variants), len(set(variants)), name)
            self.assertLessEqual(len(variants), 20, name)
            for variant in variants:
                self.assertRegex(variant, SAFE_RE)

    def test_unsafe_input_stripped_and_empty(self):
        variants = generate_variants("jo hn!doe")
        self.assertEqual(variants[0], "johndoe")
        self.assertTrue(all(SAFE_RE.match(v) for v in variants))
        self.assertEqual(generate_variants(""), [])
        self.assertEqual(generate_variants("!!!"), [])
        self.assertEqual(generate_variants(None), [])


class TestCheckSiteStatus(unittest.TestCase):
    def test_found_200(self):
        opener = FakeOpener(lambda url: FakeResponse(200))
        result = check_site("john", site(), opener=opener)
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["confidence"], 0.8)
        self.assertEqual(result["site"], "Example")
        self.assertEqual(result["category"], "social")
        self.assertEqual(result["url"],
                         "https://example.example/users/john")

    def test_not_found_404_and_410(self):
        for code in (404, 410):
            opener = FakeOpener(
                lambda url, c=code: (_ for _ in ()).throw(http_error(url, c))
            )
            result = check_site("john", site(), opener=opener)
            self.assertEqual(result["status"], "not_found", code)
            self.assertEqual(result["http_status"], code)

    def test_not_found_404_returned_not_raised(self):
        opener = FakeOpener(lambda url: FakeResponse(404))
        self.assertEqual(check_site("john", site(), opener=opener)["status"],
                         "not_found")

    def test_blocked_403_and_429(self):
        for code in (403, 429):
            opener = FakeOpener(lambda url, c=code: FakeResponse(c))
            result = check_site("john", site(), opener=opener)
            self.assertEqual(result["status"], "blocked", code)
            self.assertEqual(opener.call_count, 1)  # never retried

    def test_declared_error_code_wins_over_blocked(self):
        opener = FakeOpener(lambda url: FakeResponse(403))
        result = check_site("john", site(error_codes=[403]), opener=opener)
        self.assertEqual(result["status"], "not_found")

    def test_server_error_and_other_codes_unknown(self):
        for code in (500, 502, 301, 204):
            opener = FakeOpener(lambda url, c=code: FakeResponse(c))
            result = check_site("john", site(), opener=opener)
            self.assertEqual(result["status"], "unknown", code)
            self.assertEqual(opener.call_count, 1)

    def test_custom_user_agent_and_timeout_passed(self):
        opener = FakeOpener(lambda url: FakeResponse(200))
        check_site("john", site(), timeout=3.5, opener=opener)
        request, timeout = opener.requests[0]
        self.assertEqual(timeout, 3.5)
        self.assertIn("GRIM-OSINT-Hunter", request.get_header("User-agent"))


class TestCheckSiteMarker(unittest.TestCase):
    def marker_site(self, **extra):
        return site(method="marker",
                    marker_found="Profile of",
                    marker_missing="User not found", **extra)

    def test_marker_found(self):
        opener = FakeOpener(lambda url: FakeResponse(200, "<h1>Profile of john</h1>"))
        result = check_site("john", self.marker_site(), opener=opener)
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["confidence"], 0.95)

    def test_marker_missing(self):
        opener = FakeOpener(lambda url: FakeResponse(200, "User not found"))
        result = check_site("john", self.marker_site(), opener=opener)
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["confidence"], 0.95)

    def test_marker_missing_wins_when_both_present(self):
        body = "Profile of john — User not found"
        opener = FakeOpener(lambda url: FakeResponse(200, body))
        result = check_site("john", self.marker_site(), opener=opener)
        self.assertEqual(result["status"], "not_found")

    def test_neither_marker_unknown(self):
        opener = FakeOpener(lambda url: FakeResponse(200, "generic page"))
        result = check_site("john", self.marker_site(), opener=opener)
        self.assertEqual(result["status"], "unknown")

    def test_marker_case_insensitive_and_body_capped(self):
        response = FakeResponse(200, "PROFILE OF JOHN" + "x" * 300_000)
        opener = FakeOpener(lambda url: response)
        result = check_site("john", self.marker_site(), opener=opener)
        self.assertEqual(result["status"], "found")
        self.assertEqual(response.read_sizes, [200 * 1024])

    def test_single_missing_marker_absent_is_unknown_not_found(self):
        # Regression (live 2026-12-20): Instagram/X return a 200 login
        # shell for missing users; absence of marker_missing must not
        # be reported as "found".
        s = site(method="marker", marker_missing="User not found")
        opener = FakeOpener(lambda url: FakeResponse(200, "login shell"))
        result = check_site("john", s, opener=opener)
        self.assertEqual(result["status"], "unknown")

    def test_marker_found_username_placeholder(self):
        s = site(method="marker", marker_found="{username}",
                 marker_missing="User not found")
        opener = FakeOpener(lambda url: FakeResponse(200, "profile of john"))
        result = check_site("john", s, opener=opener)
        self.assertEqual(result["status"], "found")


class TestCheckSiteRedirect(unittest.TestCase):
    def redirect_site(self):
        return site(method="redirect")

    def check(self, location, code=302):
        headers = {"Location": location} if location is not None else {}
        opener = FakeOpener(lambda url: FakeResponse(code, headers=headers))
        return check_site("john.doe", self.redirect_site(), opener=opener)

    def test_redirect_to_login_not_found(self):
        for loc in ("/login", "https://example.example/accounts/login/",
                    "/signin?next=/users/john.doe"):
            self.assertEqual(self.check(loc)["status"], "not_found", loc)

    def test_redirect_to_home_or_root_not_found(self):
        for loc in ("/", "/home", "https://example.example/"):
            self.assertEqual(self.check(loc)["status"], "not_found", loc)

    def test_redirect_containing_username_found(self):
        for loc in ("/users/john.doe/", "https://example.example/@John.Doe"):
            result = self.check(loc)
            self.assertEqual(result["status"], "found", loc)
            self.assertEqual(result["http_status"], 302)

    def test_redirect_elsewhere_or_missing_location_unknown(self):
        self.assertEqual(self.check("/users/12345")["status"], "unknown")
        self.assertEqual(self.check(None)["status"], "unknown")

    def test_redirect_method_200_found_404_not_found(self):
        opener = FakeOpener(lambda url: FakeResponse(200))
        self.assertEqual(
            check_site("john", self.redirect_site(), opener=opener)["status"],
            "found")
        opener = FakeOpener(lambda url: FakeResponse(404))
        self.assertEqual(
            check_site("john", self.redirect_site(), opener=opener)["status"],
            "not_found")

    def test_redirect_via_http_error(self):
        # The real no-redirect opener surfaces 3xx as HTTPError.
        def handler(url):
            raise http_error(url, 302, headers={"Location": "/login"})
        result = check_site("john", self.redirect_site(),
                            opener=FakeOpener(handler))
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["http_status"], 302)


class TestEncodingAndRetry(unittest.TestCase):
    def test_username_url_encoded_no_injection(self):
        opener = FakeOpener(lambda url: FakeResponse(200))
        result = check_site("../admin?x=1#frag", site(), opener=opener)
        expected = "https://example.example/users/..%2Fadmin%3Fx%3D1%23frag"
        self.assertEqual(opener.urls, [expected])
        self.assertEqual(result["url"], expected)
        self.assertNotIn("?x=1", opener.urls[0])
        self.assertNotIn("/admin", opener.urls[0].split("/users/")[1])

    def test_retry_once_on_timeout_then_success(self):
        attempts = {"n": 0}

        def handler(url):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise TimeoutError("timed out")
            return FakeResponse(200)

        opener = FakeOpener(handler)
        result = check_site("john", site(), opener=opener)
        self.assertEqual(result["status"], "found")
        self.assertEqual(opener.call_count, 2)

    def test_retry_once_on_connection_error_then_unknown(self):
        def handler(url):
            raise urllib.error.URLError(ConnectionRefusedError("refused"))

        opener = FakeOpener(handler)
        result = check_site("john", site(), opener=opener)
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["http_status"])
        self.assertEqual(opener.call_count, 2)  # exactly one retry

    def test_no_retry_on_unexpected_error(self):
        def handler(url):
            raise ValueError("boom")

        opener = FakeOpener(handler)
        result = check_site("john", site(), opener=opener)
        self.assertEqual(result["status"], "unknown")
        self.assertIn("ValueError", result["detail"])
        self.assertEqual(opener.call_count, 1)


class TestCheckUsername(unittest.TestCase):
    def setUp(self):
        self.sites = [
            site("Beta", "social"),
            site("Alpha", "dev"),
            site("Gamma", "social"),
        ]

        def handler(url):
            if "beta.example" in url:
                return FakeResponse(404)
            return FakeResponse(200)

        self.opener = FakeOpener(handler)

    def test_sorted_found_first_then_site_name(self):
        results = check_username("john", self.sites, opener=self.opener)
        self.assertEqual([r["site"] for r in results],
                         ["Alpha", "Gamma", "Beta"])
        self.assertEqual([r["status"] for r in results],
                         ["found", "found", "not_found"])
        self.assertNotIn("variant", results[0])

    def test_categories_filter(self):
        results = check_username("john", self.sites, categories=["dev"],
                                 opener=self.opener)
        self.assertEqual([r["site"] for r in results], ["Alpha"])
        results = check_username("john", self.sites, categories="social",
                                 opener=self.opener)
        self.assertEqual({r["site"] for r in results}, {"Beta", "Gamma"})

    def test_variants_adds_variant_key(self):
        sites = [site("Alpha", "dev")]
        results = check_username("john.doe", sites, variants=True,
                                 opener=self.opener)
        self.assertEqual(len(results), len(generate_variants("john.doe")))
        self.assertTrue(all("variant" in r for r in results))
        self.assertIn("john.doe", [r["variant"] for r in results])
        self.assertIn("john_doe", [r["variant"] for r in results])
        # Every variant was actually requested, URL-encoded as needed.
        self.assertTrue(any("john_doe" in u for u in self.opener.urls))

    def test_empty_sites(self):
        self.assertEqual(check_username("john", [], opener=self.opener), [])

    def test_workers_clamped_to_32(self):
        sites = [site(f"S{i:02d}", "social") for i in range(40)]
        state = {"now": 0, "peak": 0}
        lock = threading.Lock()

        def handler(url):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.02)
            with lock:
                state["now"] -= 1
            return FakeResponse(200)

        results = check_username("john", sites, workers=1000,
                                 opener=FakeOpener(handler))
        self.assertEqual(len(results), 40)
        self.assertLessEqual(state["peak"], 32)
        self.assertGreater(state["peak"], 1)  # actually concurrent

    def test_workers_zero_clamped_not_crash(self):
        results = check_username("john", self.sites, workers=0,
                                 opener=self.opener)
        self.assertEqual(len(results), 3)


class TestProxyEnv(unittest.TestCase):
    def test_proxy_handler_honours_env(self):
        env = {"HTTPS_PROXY": "http://proxy.example:8080",
               "HTTP_PROXY": "http://proxy.example:3128"}
        with mock.patch.dict(os.environ, env, clear=False):
            handler = engine._proxy_handler()
        self.assertEqual(handler.proxies.get("https"),
                         "http://proxy.example:8080")
        self.assertEqual(handler.proxies.get("http"),
                         "http://proxy.example:3128")


if __name__ == "__main__":
    unittest.main()
