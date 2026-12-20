"""Email / breach analysis engine for GRIM OSINT Hunter.

Python 3.11+, standard library only (zero dependencies).

Safety contract
---------------
Breach / paste data comes *only* from the official Have I Been Pwned API v3,
using the user's own key (``hibp_key`` argument or the ``HIBP_API_KEY``
environment variable). Only metadata is returned (name, date, data classes,
pwn count, domain, verified flag / paste source, id, date, email count).
Passwords and scraped leak databases are never touched. The API key is never
logged, printed, or included in any returned structure (results are scrubbed
for it defensively before returning).

Injection points (for tests / embedding)
----------------------------------------
``opener``
    Callable ``opener(request, timeout) -> response`` where ``request`` is a
    :class:`urllib.request.Request` and ``response`` exposes ``.status`` or
    ``.getcode()`` plus ``.read()``. HTTP failures may either be returned as a
    response with an error status or raised as
    :class:`urllib.error.HTTPError`; both are handled.
``dns_resolver``
    Callable ``dns_resolver(name, record_type) -> iterable[str]`` where
    ``record_type`` is ``"MX"`` or ``"TXT"``. MX entries may be bare hosts or
    ``"<preference> <host>"`` strings (or ``(preference, host)`` tuples).
    A one-argument resolver returning a ``{"MX": [...], "TXT": [...]}`` dict
    is also accepted. The default resolver is a minimal stdlib DNS client
    speaking UDP (with TCP fallback on truncation) to the system nameserver.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

__all__ = ["validate_email", "analyze_email"]

_USER_AGENT = "GRIM-OSINT-Hunter/1.0 (+https://haveibeenpwned.com/API/v3)"
_HIBP_BASE = "https://haveibeenpwned.com/api/v3"
_HIBP_HINT = "Set HIBP_API_KEY (get one at haveibeenpwned.com/API/Key)"

_DNS_TIMEOUT = 3.0
_HTTP_TIMEOUT = 10.0

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)

# Data classes (lower-cased) that materially raise risk beyond a plain breach.
_SENSITIVE_CLASSES = {
    "bank account numbers",
    "credit cards",
    "driver's licenses",
    "drivers licenses",
    "financial data",
    "government issued ids",
    "health data",
    "passport numbers",
    "social security numbers",
}


# ---------------------------------------------------------------------------
# Validation / small helpers
# ---------------------------------------------------------------------------

def validate_email(email: Any) -> bool:
    """Return True iff *email* is a syntactically valid email address.

    Checks: string type, no whitespace anywhere, overall/local/domain length
    limits (254/64/253 per RFC 5321), exactly one ``@``, a sane local part
    (no leading/trailing/consecutive dots) and a dotted domain whose final
    label is an alphabetic TLD of at least two characters.
    """
    if not isinstance(email, str):
        return False
    if not email or len(email) > 254:
        return False
    if any(ch.isspace() for ch in email):
        return False
    if email.count("@") != 1:
        return False
    local, domain = email.split("@")
    if not local or len(local) > 64:
        return False
    if not domain or len(domain) > 253:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    if not _EMAIL_RE.match(email):
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if len(tld) < 2 or not tld.isalpha():
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def _normalize(email: Any) -> str:
    if not isinstance(email, str):
        return ""
    return email.strip().lower()


def _scrub_secret(obj: Any, secret: Optional[str]) -> Any:
    """Recursively remove *secret* from every string in *obj* (defensive)."""
    if not secret:
        return obj
    if isinstance(obj, str):
        return obj.replace(secret, "[redacted]") if secret in obj else obj
    if isinstance(obj, dict):
        return {
            _scrub_secret(k, secret): _scrub_secret(v, secret)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [_scrub_secret(v, secret) for v in obj]
    return obj


# ---------------------------------------------------------------------------
# Disposable domains (bundled JSON)
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _disposable_domains() -> frozenset:
    path = Path(__file__).resolve().parent / "data" / "disposable_domains.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return frozenset({"mailinator.com", "guerrillamail.com", "yopmail.com"})
    domains = set()
    items: Iterable[Any] = raw if isinstance(raw, (list, tuple)) else []
    if isinstance(raw, dict):  # tolerate {"domains": [...]} shape
        items = raw.get("domains", []) or []
    for item in items:
        if isinstance(item, str) and item.strip():
            domains.add(item.strip().lower().rstrip("."))
    return frozenset(domains)


def _is_disposable(domain: str) -> bool:
    if not domain:
        return False
    domains = _disposable_domains()
    if domain in domains:
        return True
    # A subdomain of a known disposable domain is disposable too.
    return any(domain.endswith("." + known) for known in domains)


# ---------------------------------------------------------------------------
# Username candidates
# ---------------------------------------------------------------------------

def _username_candidates(local: str) -> list:
    if not local:
        return []
    local = local.lower()
    candidates: list = []

    def add(value: str) -> None:
        value = value.strip().strip(".")
        if value and value not in candidates:
            candidates.append(value)

    add(local)                                   # full local part
    base = local.split("+", 1)[0]                # strip +tag
    add(base)
    parts = [p for p in re.split(r"[._\-]+", base) if p]
    for part in parts:                           # dot/underscore splits
        if len(part) >= 2:
            add(part)
    stripped = re.sub(r"[^a-z0-9]", "", base)
    add(stripped)
    no_digits = re.sub(r"\d+$", "", stripped)
    if len(no_digits) >= 2:
        add(no_digits)
    if len(parts) >= 2:
        first, last = parts[0], parts[-1]
        add("".join(parts))                      # first+last combos
        add("_".join(parts))
        add(".".join(parts))
        add("-".join(parts))
        add(first[0] + last)                     # jdoe
        add(first + last[0])                     # johnd
        add(last + first)
        add(last + "." + first)
    return candidates[:10]


# ---------------------------------------------------------------------------
# Minimal stdlib DNS client (MX / TXT over UDP, TCP fallback on truncation)
# ---------------------------------------------------------------------------

_QTYPES = {"A": 1, "MX": 15, "TXT": 16}


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna") if label else b""
        if not encoded or len(encoded) > 63:
            raise ValueError("invalid DNS label")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _build_dns_query(name: str, qtype: int, query_id: int) -> bytes:
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)  # RD set
    return header + _encode_name(name) + struct.pack(">HH", qtype, 1)


def _parse_name(data: bytes, offset: int) -> tuple:
    """Parse a (possibly compressed) DNS name; return (name, next_offset)."""
    labels = []
    next_offset: Optional[int] = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("DNS name out of bounds")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if next_offset is None:
                next_offset = offset + 2
            offset = pointer
            jumps += 1
            if jumps > 32:
                raise ValueError("DNS pointer loop")
            continue
        if length & 0xC0:
            raise ValueError("invalid DNS label type")
        start, end = offset + 1, offset + 1 + length
        if end > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[start:end].decode("utf-8", "replace"))
        offset = end
    return ".".join(labels), (next_offset if next_offset is not None else offset)


def _parse_dns_response(data: bytes, qtype: int) -> list:
    """Extract MX (``"pref host"``) or TXT (string) answers from a response."""
    if len(data) < 12:
        return []
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if flags & 0x000F:  # non-zero RCODE (e.g. NXDOMAIN)
        return []
    offset = 12
    try:
        for _ in range(qdcount):
            _name, offset = _parse_name(data, offset)
            offset += 4  # QTYPE + QCLASS
        results = []
        for _ in range(ancount):
            _name, offset = _parse_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack(
                ">HHIH", data[offset:offset + 10]
            )
            offset += 10
            rdata_start, rdata_end = offset, offset + rdlength
            if rdata_end > len(data):
                break
            if rtype == qtype == _QTYPES["MX"] and rdlength >= 3:
                (preference,) = struct.unpack(">H", data[rdata_start:rdata_start + 2])
                exchange, _ = _parse_name(data, rdata_start + 2)
                if exchange:
                    results.append(f"{preference} {exchange}")
            elif rtype == qtype == _QTYPES["TXT"]:
                chunks, pos = [], rdata_start
                while pos < rdata_end:
                    size = data[pos]
                    pos += 1
                    chunks.append(data[pos:pos + size].decode("utf-8", "replace"))
                    pos += size
                results.append("".join(chunks))
            offset = rdata_end
        return results
    except (ValueError, struct.error, IndexError):
        return []


def _system_nameserver(resolv_conf: str = "/etc/resolv.conf") -> str:
    try:
        with open(resolv_conf, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split("#", 1)[0].split(";", 1)[0].split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    ipaddress.ip_address(parts[1])  # validate
                    return parts[1]
    except (OSError, ValueError):
        pass
    return "1.1.1.1"


def _default_dns_resolver(name: str, record_type: str,
                          timeout: float = _DNS_TIMEOUT) -> list:
    """Resolve MX/TXT via a raw UDP DNS query; failures return ``[]``."""
    qtype = _QTYPES.get(record_type.upper())
    if qtype is None or not name:
        return []
    server = _system_nameserver()
    try:
        family = (socket.AF_INET6
                  if ipaddress.ip_address(server).version == 6
                  else socket.AF_INET)
    except ValueError:
        family = socket.AF_INET
    query_id = secrets.randbelow(65536)
    try:
        query = _build_dns_query(name, qtype, query_id)
    except (ValueError, UnicodeError):
        return []
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (server, 53))
            data, _addr = sock.recvfrom(4096)
    except OSError:
        return []
    if len(data) < 2 or struct.unpack(">H", data[:2])[0] != query_id:
        return []
    if len(data) >= 3 and data[2] & 0x02:  # TC bit: retry over TCP
        try:
            with socket.create_connection((server, 53), timeout=timeout) as tcp:
                tcp.sendall(struct.pack(">H", len(query)) + query)
                raw_len = tcp.recv(2)
                if len(raw_len) < 2:
                    return []
                (size,) = struct.unpack(">H", raw_len)
                chunks = []
                while size > 0:
                    chunk = tcp.recv(size)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size -= len(chunk)
                data = b"".join(chunks)
        except OSError:
            return []
        if len(data) < 2 or struct.unpack(">H", data[:2])[0] != query_id:
            return []
    return _parse_dns_response(data, qtype)


def _call_resolver(resolver: Callable, name: str, record_type: str) -> Any:
    """Call an injected resolver, tolerating a one-argument signature."""
    try:
        params = [
            p for p in inspect.signature(resolver).parameters.values()
            if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD,
                          p.VAR_POSITIONAL)
        ]
        takes_one = (
            len(params) == 1
            and params[0].kind is not inspect.Parameter.VAR_POSITIONAL
        )
    except (TypeError, ValueError):
        takes_one = False
    if takes_one:
        return resolver(name)
    return resolver(name, record_type)


def _normalize_records(raw: Any, record_type: str) -> list:
    """Coerce assorted resolver return shapes into a list of strings."""
    if raw is None:
        return []
    if isinstance(raw, dict):
        for key in (record_type, record_type.lower(), record_type.upper()):
            if key in raw:
                return _normalize_records(raw[key], record_type)
        return []
    if isinstance(raw, (str, bytes)):
        raw = [raw]
    records = []
    try:
        iterator = iter(raw)
    except TypeError:
        return []
    for item in iterator:
        if isinstance(item, bytes):
            records.append(item.decode("utf-8", "replace"))
        elif isinstance(item, str):
            records.append(item)
        elif isinstance(item, (list, tuple)) and item:
            if len(item) >= 2 and isinstance(item[0], (int, float)):
                records.append(f"{int(item[0])} {item[1]}")
            else:
                records.append(str(item[-1]))
        elif isinstance(item, dict):
            for key in ("exchange", "host", "value", "txt", "data", "target"):
                if item.get(key):
                    pref = item.get("preference", item.get("priority"))
                    records.append(
                        f"{pref} {item[key]}" if pref is not None
                        else str(item[key])
                    )
                    break
        elif item is not None:
            records.append(str(item))
    return records


def _dns_records(resolver: Callable, name: str, record_type: str) -> list:
    try:
        raw = _call_resolver(resolver, name, record_type)
    except Exception:
        return []
    return _normalize_records(raw, record_type)


def _mx_hosts(resolver: Callable, domain: str) -> list:
    parsed = []
    for index, record in enumerate(_dns_records(resolver, domain, "MX")):
        text = record.strip().rstrip(".")
        if not text:
            continue
        parts = text.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            preference, host = int(parts[0]), parts[1].strip().rstrip(".")
        else:
            preference, host = 0, text
        host = host.lower()
        if host and host != ".":
            parsed.append((preference, index, host))
    parsed.sort(key=lambda entry: (entry[0], entry[1]))
    hosts: list = []
    for _pref, _idx, host in parsed:
        if host not in hosts:
            hosts.append(host)
    return hosts


def _txt_record(resolver: Callable, name: str, prefix: str) -> Optional[str]:
    for record in _dns_records(resolver, name, "TXT"):
        text = record.strip().strip('"').strip()
        if text.lower().startswith(prefix.lower()):
            return text
    return None


# ---------------------------------------------------------------------------
# HTTP via injected opener
# ---------------------------------------------------------------------------

def _default_opener(request: urllib.request.Request, timeout: float):
    return urllib.request.urlopen(request, timeout=timeout)


def _header(headers: Any, name: str) -> Optional[str]:
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        for candidate in (name, name.lower(), name.title()):
            try:
                value = getter(candidate)
            except Exception:
                value = None
            if value is not None:
                return str(value)
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == name.lower():
                return str(value)
    return None


def _fetch(opener: Callable, request: urllib.request.Request,
           timeout: float = _HTTP_TIMEOUT) -> tuple:
    """Return ``(status|None, body_bytes, headers)``; never raises.

    ``status`` is ``None`` on a transport-level failure. HTTP error statuses
    are reported whether the opener returns them or raises ``HTTPError``.
    """
    try:
        response = opener(request, timeout)
    except urllib.error.HTTPError as exc:
        body = b""
        try:
            raw = exc.read()
            body = raw if isinstance(raw, bytes) else str(raw or "").encode()
        except Exception:
            pass
        return exc.code, body, getattr(exc, "headers", None) or getattr(exc, "hdrs", None)
    except Exception:
        return None, b"", None

    status = getattr(response, "status", None)
    if status is None:
        getcode = getattr(response, "getcode", None)
        if callable(getcode):
            try:
                status = getcode()
            except Exception:
                status = None
    body = b""
    reader = getattr(response, "read", None)
    if callable(reader):
        try:
            raw = reader()
            if isinstance(raw, bytes):
                body = raw
            elif isinstance(raw, str):
                body = raw.encode("utf-8", "replace")
        except Exception:
            body = b""
    headers = getattr(response, "headers", None)
    if headers is None:
        info = getattr(response, "info", None)
        if callable(info):
            try:
                headers = info()
            except Exception:
                headers = None
    closer = getattr(response, "close", None)
    if callable(closer):
        try:
            closer()
        except Exception:
            pass
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    return status, body, headers


def _request(url: str, headers: Optional[dict] = None,
             method: str = "GET") -> urllib.request.Request:
    merged = {"User-Agent": _USER_AGENT, "Accept": "application/json"}
    if headers:
        merged.update(headers)
    return urllib.request.Request(url, headers=merged, method=method)


def _gravatar(opener: Callable, email: str) -> dict:
    digest = hashlib.md5(email.encode("utf-8")).hexdigest()
    url = f"https://www.gravatar.com/avatar/{digest}?d=404"
    status, _body, _headers = _fetch(opener, _request(url, method="HEAD"))
    exists = status == 200
    return {
        "exists": exists,
        "profile_url": f"https://www.gravatar.com/{digest}" if exists else None,
        "hash": digest,
    }


def _github(opener: Callable, email: str) -> dict:
    # Quoted exact-phrase query: unquoted, GitHub tokenises the address and
    # returns unrelated accounts (observed live with test@example.com).
    query = urllib.parse.quote(f'"{email}"', safe="@._-") + "+in:email"
    url = f"https://api.github.com/search/users?q={query}&per_page=5"
    request = _request(url, {"Accept": "application/vnd.github+json"})
    status, body, _headers = _fetch(opener, request)
    if status != 200:
        return {"searched": False, "users": []}
    try:
        payload = json.loads(body.decode("utf-8", "replace") or "{}")
    except ValueError:
        return {"searched": False, "users": []}
    users = []
    items = payload.get("items") if isinstance(payload, dict) else None
    for item in items or []:
        if isinstance(item, dict) and item.get("login"):
            users.append({
                "login": str(item["login"]),
                "html_url": str(item.get("html_url") or ""),
            })
    return {"searched": True, "users": users[:5]}


# ---------------------------------------------------------------------------
# Have I Been Pwned (official API v3, metadata only)
# ---------------------------------------------------------------------------

def _retry_after(headers: Any) -> Any:
    raw = _header(headers, "Retry-After")
    if raw is None:
        return None
    raw = raw.strip()
    return int(raw) if raw.isdigit() else raw


def _hibp_error(status: Optional[int], headers: Any) -> dict:
    if status == 429:
        retry_after = _retry_after(headers)
        if retry_after is not None:
            note = (
                "Rate limited by Have I Been Pwned (HTTP 429); "
                f"Retry-After: {retry_after} seconds — do not retry immediately."
            )
        else:
            note = (
                "Rate limited by Have I Been Pwned (HTTP 429); "
                "honour the Retry-After header and do not retry immediately."
            )
        return {
            "status": "error",
            "items": [],
            "error": "rate_limited",
            "retry_after": retry_after,
            "note": note,
        }
    if status is None:
        return {
            "status": "error",
            "items": [],
            "error": "network_error",
            "note": "Have I Been Pwned request failed (network error).",
        }
    return {
        "status": "error",
        "items": [],
        "error": f"http_{status}",
        "note": f"Have I Been Pwned request failed with HTTP {status}.",
    }


def _hibp_section(opener: Callable, url: str, api_key: str,
                  mapper: Callable[[dict], dict]) -> dict:
    request = _request(url, {"hibp-api-key": api_key})
    status, body, headers = _fetch(opener, request)
    if status == 404:  # HIBP: account not found in any breach/paste
        return {"status": "ok", "items": []}
    if status != 200:
        return _hibp_error(status, headers)
    try:
        payload = json.loads(body.decode("utf-8", "replace") or "[]")
    except ValueError:
        return {
            "status": "error",
            "items": [],
            "error": "invalid_response",
            "note": "Have I Been Pwned returned an unreadable response.",
        }
    if not isinstance(payload, list):
        return {
            "status": "error",
            "items": [],
            "error": "invalid_response",
            "note": "Have I Been Pwned returned an unexpected response shape.",
        }
    return {
        "status": "ok",
        "items": [mapper(item) for item in payload if isinstance(item, dict)],
    }


def _map_breach(item: dict) -> dict:
    """Metadata only — every other HIBP field is deliberately dropped."""
    classes = item.get("DataClasses")
    pwn_count = item.get("PwnCount")
    return {
        "name": str(item.get("Name") or ""),
        "date": item.get("BreachDate") or None,
        "data_classes": [str(c) for c in classes] if isinstance(classes, list) else [],
        "pwn_count": int(pwn_count) if isinstance(pwn_count, (int, float)) else 0,
        "domain": str(item.get("Domain") or ""),
        "verified": bool(item.get("IsVerified")),
    }


def _map_paste(item: dict) -> dict:
    count = item.get("EmailCount")
    return {
        "source": str(item.get("Source") or ""),
        "id": str(item.get("Id") or ""),
        "date": item.get("Date") or None,
        "email_count": int(count) if isinstance(count, (int, float)) else 0,
    }


def _skipped_no_key() -> dict:
    return {"status": "skipped_no_key", "items": [], "hint": _HIBP_HINT}


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

def _risk(disposable: bool, mx: list, breaches: dict, pastes: dict) -> tuple:
    score = 0
    reasons: list = []

    breach_items = breaches.get("items") or []
    if breach_items:
        points = min(40, len(breach_items) * 10)
        score += points
        reasons.append(
            f"Found in {len(breach_items)} known breach(es) (+{points})"
        )
        classes = {
            str(cls).strip().lower()
            for item in breach_items
            for cls in (item.get("data_classes") or [])
        }
        if "passwords" in classes:
            score += 20
            reasons.append("Breach data includes passwords (+20)")
        sensitive = sorted(classes & _SENSITIVE_CLASSES)
        if sensitive:
            score += 10
            reasons.append(
                "Breach data includes sensitive classes: "
                + ", ".join(sensitive) + " (+10)"
            )

    paste_items = pastes.get("items") or []
    if paste_items:
        points = min(15, len(paste_items) * 5)
        score += points
        reasons.append(f"Found in {len(paste_items)} paste(s) (+{points})")

    if disposable:
        score += 25
        reasons.append("Disposable email domain (+25)")

    if not mx:
        score += 15
        reasons.append("No MX records found for domain (+15)")

    return min(100, score), reasons


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def analyze_email(email: Any, hibp_key: Optional[str] = None,
                  opener: Optional[Callable] = None,
                  dns_resolver: Optional[Callable] = None) -> dict:
    """Analyse an email address. See module docstring for the safety contract.

    ``hibp_key=None`` falls back to the ``HIBP_API_KEY`` environment variable;
    an empty/missing key skips breach and paste lookups entirely.
    """
    normalized = _normalize(email)
    valid = validate_email(normalized)
    if "@" in normalized:
        local, domain = normalized.split("@", 1)
    else:
        local, domain = normalized, ""

    if hibp_key is None:
        api_key = (os.environ.get("HIBP_API_KEY") or "").strip()
    else:
        api_key = str(hibp_key).strip()

    digest = hashlib.md5(normalized.encode("utf-8")).hexdigest()

    if not valid:
        skipped = (
            _skipped_no_key() if not api_key
            else {"status": "skipped_invalid", "items": []}
        )
        result = {
            "email": normalized,
            "valid": False,
            "local": local,
            "domain": domain,
            "disposable": False,
            "mx": [],
            "spf": None,
            "dmarc": None,
            "gravatar": {"exists": False, "profile_url": None, "hash": digest},
            "username_candidates": _username_candidates(local),
            "github": {"searched": False, "users": []},
            "breaches": dict(skipped),
            "pastes": dict(skipped),
            "risk_score": 0,
            "risk_reasons": ["Invalid email address format"],
        }
        return _scrub_secret(result, api_key)

    http = opener if opener is not None else _default_opener
    resolver = dns_resolver if dns_resolver is not None else _default_dns_resolver

    disposable = _is_disposable(domain)
    mx = _mx_hosts(resolver, domain)
    spf = _txt_record(resolver, domain, "v=spf1")
    dmarc = _txt_record(resolver, f"_dmarc.{domain}", "v=DMARC1")
    gravatar = _gravatar(http, normalized)
    github = _github(http, normalized)

    if not api_key:
        breaches = _skipped_no_key()
        pastes = _skipped_no_key()
    else:
        quoted = urllib.parse.quote(normalized, safe="")
        breaches = _hibp_section(
            http,
            f"{_HIBP_BASE}/breachedaccount/{quoted}?truncateResponse=false",
            api_key,
            _map_breach,
        )
        pastes = _hibp_section(
            http,
            f"{_HIBP_BASE}/pasteaccount/{quoted}",
            api_key,
            _map_paste,
        )

    risk_score, risk_reasons = _risk(disposable, mx, breaches, pastes)

    result = {
        "email": normalized,
        "valid": True,
        "local": local,
        "domain": domain,
        "disposable": disposable,
        "mx": mx,
        "spf": spf,
        "dmarc": dmarc,
        "gravatar": gravatar,
        "username_candidates": _username_candidates(local),
        "github": github,
        "breaches": breaches,
        "pastes": pastes,
        "risk_score": risk_score,
        "risk_reasons": risk_reasons,
    }
    return _scrub_secret(result, api_key)
