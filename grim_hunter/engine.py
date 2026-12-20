"""Username checking engine for GRIM OSINT Hunter.

Zero dependencies: Python 3.11+ standard library only
(``urllib`` + ``concurrent.futures``).

Site schema::

    {
        "name": "GitHub",
        "category": "dev",
        "url": "https://github.com/{username}",
        "method": "status" | "marker" | "redirect",
        "marker_found": "optional substring present on a real profile",
        "marker_missing": "optional substring present when user is absent",
        "error_codes": [404],          # optional HTTP codes meaning absent
    }

Result schema::

    {"site": str, "category": str, "url": str,
     "status": "found" | "not_found" | "unknown" | "blocked",
     "http_status": int | None, "confidence": float, "detail": str}

``check_username(..., variants=True)`` additionally sets ``"variant"``.

Design notes
------------
* The username is always URL-encoded with ``quote(username, safe="")``
  before substitution into the site template, so a hostile username such
  as ``../admin?x=1`` can never break out of its URL path segment.
* ``redirect``-method sites are fetched with a no-redirect opener so the
  ``Location`` header itself is the evidence (login/home => absent,
  a URL still containing the username => present). Other methods use
  urllib's normal redirect-following opener.
* Site-specific ``error_codes`` win over the generic 403/429 handling:
  some sites answer 403 for a missing profile, and the site definition
  is the authority on what its own codes mean. A bare 429 (not listed in
  ``error_codes``) is ``blocked`` and is never retried.
* Exactly one retry, with a small backoff, on timeout / connection
  errors only. HTTP responses (including 5xx) are evidence, not errors,
  and are never retried.
* Marker bodies are capped at 200 KB and decoded with ``errors="ignore"``.
  ``marker_missing`` is checked before ``marker_found`` because error
  pages often still echo the searched username. If only one marker is
  configured, its absence on a 200 is treated as the opposite verdict at
  lower confidence; with both configured and neither present the result
  is ``unknown``, per spec.
* The default opener honours ``HTTPS_PROXY`` / ``HTTP_PROXY`` (either
  case) from the environment via ``urllib.request.ProxyHandler``.
* ``opener`` injection: any callable ``opener(request, timeout)`` returning
  a response-like object (``.status``/``.getcode()``, ``.headers``,
  ``.read(n)``) works, which is how the tests run with zero network.
  ``urllib.error.HTTPError`` is handled as a response, not an exception.
"""

from __future__ import annotations

import http.client
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

__all__ = [
    "generate_variants",
    "check_site",
    "check_username",
    "validate_username",
]

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36 "
    "GRIM-OSINT-Hunter/1.0"
)

_MAX_VARIANTS = 20
_MAX_WORKERS = 32
_BODY_CAP = 200 * 1024  # 200 KB marker body cap
_RETRY_BACKOFF = 0.2  # seconds, before the single retry
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]")

# Separator swaps, in priority order: (from, to). "" means "remove".
_SEPARATOR_SWAPS = (
    (".", "_"),
    (".", "-"),
    ("_", "."),
    ("_", "-"),
    ("-", "."),
    ("-", "_"),
    (".", ""),
    ("_", ""),
    ("-", ""),
)

_SUFFIXES = ("1", "123", "_1", "_official", "official", "_real", "_dev", "_hq")
_PREFIXES = ("the", "the_", "its_", "real_")

# Redirect targets that mean "no such profile".
_LOGIN_HINTS = ("login", "signin", "sign-in", "sign_in", "signup", "sign-up",
                "register", "/auth")
_HOME_PATHS = ("", "/", "/home", "/home/", "/index", "/index.html",
               "/index.php", "/explore", "/explore/")


# --------------------------------------------------------------------------
# Username helpers
# --------------------------------------------------------------------------

def validate_username(username) -> bool:
    """True iff 1-39 chars of ``[A-Za-z0-9._-]``, no leading/trailing
    dot, and no ``..``."""
    if not isinstance(username, str):
        return False
    if not 1 <= len(username) <= 39:
        return False
    if not _USERNAME_RE.match(username):
        return False
    if username.startswith(".") or username.endswith("."):
        return False
    if ".." in username:
        return False
    return True


def generate_variants(username: str) -> list[str]:
    """Return up to ~20 deduped username variants, original first.

    Order: original, dot/underscore/hyphen swaps (including separator
    removal), common suffixes, common prefixes. Every variant contains
    only ``[A-Za-z0-9._-]``; unsafe characters in the input are stripped
    before generating anything.
    """
    if not isinstance(username, str):
        return []
    base = _UNSAFE_RE.sub("", username)
    if not base:
        return []

    candidates: list[str] = [base]

    for src, dst in _SEPARATOR_SWAPS:
        if src in base:
            candidates.append(base.replace(src, dst))
    # All separators normalised to one kind (mixed-separator usernames).
    for dst in ("_", ".", "-"):
        candidates.append(re.sub(r"[._-]", dst, base))

    candidates.extend(base + suffix for suffix in _SUFFIXES)
    candidates.extend(prefix + base for prefix in _PREFIXES)

    seen: set[str] = set()
    variants: list[str] = []
    for cand in candidates:
        if not cand or cand in seen:
            continue
        if _UNSAFE_RE.search(cand):  # defensive; construction is safe
            continue
        seen.add(cand)
        variants.append(cand)
        if len(variants) >= _MAX_VARIANTS:
            break
    return variants


# --------------------------------------------------------------------------
# HTTP plumbing
# --------------------------------------------------------------------------

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the caller can inspect ``Location`` itself.

    Returning ``None`` makes urllib raise ``HTTPError`` with the 3xx code,
    which :func:`check_site` treats as a normal response.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _proxy_handler() -> urllib.request.ProxyHandler:
    """ProxyHandler honouring HTTP(S)_PROXY env vars (either case)."""
    proxies = {}
    for scheme in ("http", "https"):
        for key in (f"{scheme.upper()}_PROXY", f"{scheme}_proxy"):
            value = os.environ.get(key)
            if value:
                proxies[scheme] = value
                break
    if proxies:
        return urllib.request.ProxyHandler(proxies)
    # No explicit vars: let urllib consult the environment itself
    # (covers e.g. all_proxy / no_proxy conventions).
    return urllib.request.ProxyHandler()


def _default_opener(follow_redirects: bool):
    """Build a fresh opener callable ``(request, timeout) -> response``.

    A new opener per check keeps ``check_username`` threads independent.
    """
    handlers: list = [_proxy_handler()]
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)
    return lambda request, timeout: opener.open(request, timeout=timeout)


def _response_code(resp) -> int | None:
    for attr in ("status", "code"):
        value = getattr(resp, attr, None)
        if isinstance(value, int):
            return value
    getcode = getattr(resp, "getcode", None)
    if callable(getcode):
        try:
            value = getcode()
        except Exception:
            return None
        if isinstance(value, int):
            return value
    return None


def _header(resp, name: str) -> str | None:
    headers = getattr(resp, "headers", None)
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        for key in (name, name.lower(), name.title()):
            try:
                value = getter(key)
            except Exception:
                value = None
            if value:
                return str(value)
    # Plain dict with unexpected casing.
    try:
        items = headers.items()
    except Exception:
        return None
    for key, value in items:
        if str(key).lower() == name.lower() and value:
            return str(value)
    return None


def _read_body(resp) -> str:
    """Read at most 200 KB, decode UTF-8 ignoring errors."""
    read = getattr(resp, "read", None)
    if not callable(read):
        return ""
    try:
        raw = read(_BODY_CAP)
    except Exception:
        return ""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw[:_BODY_CAP]
    return bytes(raw[:_BODY_CAP]).decode("utf-8", errors="ignore")


def _is_retryable(exc: BaseException) -> bool:
    """Timeout / connection failures get one retry; nothing else does.

    ``HTTPError`` is a response, never retryable (this also guarantees a
    429 is never retried). ``URLError``/``OSError`` cover timeouts,
    refused/reset connections and DNS failures; ``HTTPException`` covers
    truncated/garbled responses.
    """
    if isinstance(exc, urllib.error.HTTPError):
        return False
    return isinstance(
        exc,
        (TimeoutError, ConnectionError, urllib.error.URLError,
         http.client.HTTPException, OSError),
    )


# --------------------------------------------------------------------------
# Single-site check
# --------------------------------------------------------------------------

def _result(site, url, status, http_status, confidence, detail) -> dict:
    return {
        "site": site.get("name", ""),
        "category": site.get("category", ""),
        "url": url,
        "status": status,
        "http_status": http_status,
        "confidence": float(confidence),
        "detail": detail,
    }


def _classify_redirect(username: str, location: str | None):
    """Return (status, confidence, detail) for a 3xx Location."""
    if not location:
        return "unknown", 0.0, "redirect without Location header"
    parsed = urllib.parse.urlparse(location)
    path = (parsed.path or "").lower()
    lowered = location.lower()

    # Login/home wins even if the URL also echoes the username
    # (e.g. /login?next=/user/john).
    if any(hint in path for hint in _LOGIN_HINTS):
        return "not_found", 0.85, f"redirected to login page: {location}"
    if path in _HOME_PATHS:
        return "not_found", 0.85, f"redirected to home/root: {location}"

    encoded = urllib.parse.quote(username, safe="").lower()
    if username.lower() in lowered or (encoded and encoded in lowered):
        return "found", 0.85, f"redirected to profile URL: {location}"

    return "unknown", 0.3, f"redirected elsewhere: {location}"


def _classify(username: str, site: dict, url: str, resp, code: int | None) -> dict:
    method = str(site.get("method") or "status").lower()
    error_codes = site.get("error_codes") or []

    if code is None:
        return _result(site, url, "unknown", None, 0.0,
                       "response had no HTTP status code")

    # Site-declared absence codes are authoritative (even 403/429).
    if code in error_codes:
        return _result(site, url, "not_found", code, 0.9,
                       f"HTTP {code} is a declared error code for this site")
    if code in (404, 410):
        return _result(site, url, "not_found", code, 0.9, f"HTTP {code}")
    if code == 429:
        return _result(site, url, "blocked", code, 0.0,
                       "HTTP 429 rate limited (not retried)")
    if code == 403:
        return _result(site, url, "blocked", code, 0.0,
                       "HTTP 403 forbidden (blocked / bot wall)")
    if 500 <= code <= 599:
        return _result(site, url, "unknown", code, 0.0,
                       f"HTTP {code} server error")

    if method == "redirect" and 300 <= code <= 399:
        location = _header(resp, "Location")
        status, confidence, detail = _classify_redirect(username, location)
        return _result(site, url, status, code, confidence,
                       f"HTTP {code}: {detail}")

    if method == "marker":
        marker_found = site.get("marker_found")
        marker_missing = site.get("marker_missing")
        if marker_found or marker_missing:
            body = _read_body(resp).lower()
            # Markers may embed {username} (verified per-site in the DB;
            # only used where the site does not echo missing usernames).
            def _marker(m):
                return str(m).replace("{username}", username).lower()
            # Missing first: error pages often echo the username too.
            if marker_missing and _marker(marker_missing) in body:
                return _result(site, url, "not_found", code, 0.95,
                               "marker_missing found in page body")
            if marker_found and _marker(marker_found) in body:
                return _result(site, url, "found", code, 0.95,
                               "marker_found found in page body")
            # Neither marker: inconclusive. Live-verified 2026-12-20:
            # Instagram/X serve a 200 login shell for missing users with
            # no missing-marker, so absence must NOT mean "found"
            # (that produced false positives for nonexistent handles).
            return _result(site, url, "unknown", code, 0.0,
                           "neither marker found in page body "
                           "(login wall / JS shell possible)")
        # No markers configured: fall through to status logic.

    if code == 200:
        return _result(site, url, "found", code, 0.8, "HTTP 200")
    return _result(site, url, "unknown", code, 0.0,
                   f"HTTP {code} (inconclusive for method={method})")


def check_site(username, site: dict, timeout=8.0, opener=None) -> dict:
    """Check one username on one site. Never raises for network issues."""
    template = str(site.get("url") or "")
    # quote(safe="") is the injection defence: '/', '?', '#', '..' etc.
    # all become %XX, so the username stays one inert path segment.
    encoded = urllib.parse.quote(str(username), safe="")
    url = template.replace("{username}", encoded)
    method = str(site.get("method") or "status").lower()

    if opener is None:
        opener = _default_opener(follow_redirects=(method != "redirect"))

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.8",
        },
        method="GET",
    )

    last_error: BaseException | None = None
    for attempt in (0, 1):  # initial try + exactly one retry
        try:
            resp = opener(request, timeout)
        except urllib.error.HTTPError as exc:
            # An HTTPError *is* the response (404, 403, 3xx from the
            # no-redirect opener, ...). Classify it; never retry.
            try:
                return _classify(username, site, url, exc, _response_code(exc))
            finally:
                _close_quietly(exc)
        except Exception as exc:  # noqa: BLE001 - verdict, not a crash
            last_error = exc
            if attempt == 0 and _is_retryable(exc):
                time.sleep(_RETRY_BACKOFF)
                continue
            break
        try:
            return _classify(username, site, url, resp, _response_code(resp))
        finally:
            _close_quietly(resp)

    detail = f"{type(last_error).__name__}: {last_error}" if last_error else "request failed"
    return _result(site, url, "unknown", None, 0.0, detail)


def _close_quietly(resp) -> None:
    close = getattr(resp, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# Multi-site check
# --------------------------------------------------------------------------

def check_username(username, sites, categories=None, workers=20,
                   timeout=8.0, variants=False, opener=None) -> list[dict]:
    """Check a username across many sites concurrently.

    Polite concurrency: ``workers`` is clamped to 1..32. Results are
    sorted found-first, then by site name (stable for variant ties, so
    the original spelling stays ahead of its variants). With
    ``variants=True`` every generated variant is checked on every site
    and each result gains a ``"variant"`` key.
    """
    if categories is None:
        selected = list(sites or [])
    else:
        if isinstance(categories, str):
            categories = [categories]
        wanted = set(categories)
        selected = [s for s in (sites or []) if s.get("category") in wanted]

    names = generate_variants(username) if variants else [username]
    if not selected or not names:
        return []

    try:
        workers = int(workers)
    except (TypeError, ValueError):
        workers = 20
    workers = max(1, min(_MAX_WORKERS, workers))

    # Task order = variant-major so stable sorting keeps the original
    # spelling first among same-site results.
    tasks = [(name, site) for name in names for site in selected]

    def run(task):
        name, site = task
        try:
            result = check_site(name, site, timeout=timeout, opener=opener)
        except Exception as exc:  # check_site shouldn't raise; belt & braces
            result = _result(site, str(site.get("url") or ""), "unknown",
                             None, 0.0, f"{type(exc).__name__}: {exc}")
        if variants:
            result["variant"] = name
        return result

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(run, tasks))

    indexed = list(enumerate(results))
    indexed.sort(key=lambda pair: (
        0 if pair[1]["status"] == "found" else 1,
        str(pair[1]["site"]).lower(),
        pair[0],
    ))
    return [result for _, result in indexed]
