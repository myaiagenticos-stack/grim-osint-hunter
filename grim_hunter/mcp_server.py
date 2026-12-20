"""MCP server for GRIM OSINT Hunter — stdlib JSON-RPC 2.0 over stdio.

Newline-delimited JSON. Supported methods:
- ``initialize``            -> protocolVersion 2024-11-05, capabilities, serverInfo
- ``notifications/initialized`` (and any notification) -> no reply
- ``ping``                  -> {}
- ``tools/list``            -> hunt_username / hunt_email / list_sites
- ``tools/call``            -> result content [{type: text, text: <json>}]
- anything else             -> JSON-RPC error -32601 (method not found)

``serve(stdin, stdout, ...)`` accepts injectable check/analyze/load
functions so tests run with fakes and no network. The HIBP API key is
read from the environment only and is never included in any response.
"""
from __future__ import annotations

import importlib
import json
import os
import sys

from .correlation import build_report

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "grim-osint-hunter"
SERVER_VERSION = "1.0.0"

_SECRET_KEYS = {"hibp_key", "api_key", "apikey", "authorization", "token", "password"}

TOOLS = [
    {
        "name": "hunt_username",
        "description": "Check a username across supported sites and return "
        "found profiles plus a correlated risk report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Username to hunt"},
                "categories": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional site categories to restrict to",
                },
            },
            "required": ["username"],
        },
    },
    {
        "name": "hunt_email",
        "description": "Analyze an email address: validity, disposable domain, "
        "MX/SPF/DMARC, Gravatar/GitHub presence, breaches and risk score.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "email": {"type": "string", "description": "Email address to analyze"},
            },
            "required": ["email"],
        },
    },
    {
        "name": "list_sites",
        "description": "List supported sites, optionally filtered by category.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "description": "Optional category filter",
                },
            },
        },
    },
]


def _sanitize(value):
    """Recursively strip anything that could carry a secret."""
    if isinstance(value, dict):
        return {
            key: _sanitize(item)
            for key, item in value.items()
            if str(key).lower() not in _SECRET_KEYS
        }
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    return value


class _Deps:
    """Resolved dependencies; injected fakes win over teammate modules."""

    def __init__(self, check_username_fn=None, analyze_email_fn=None, load_sites_fn=None):
        self._check = check_username_fn
        self._analyze = analyze_email_fn
        self._load = load_sites_fn

    def load_sites(self):
        if self._load is not None:
            return self._load()
        return importlib.import_module("grim_hunter.sites").load_sites()

    def check_username(self, username, categories=None):
        try:
            sites = self.load_sites()
        except Exception:
            sites = []
        if self._check is not None:
            return self._check(username, sites, categories=categories)
        engine = importlib.import_module("grim_hunter.engine")
        return engine.check_username(username, sites, categories=categories)

    def analyze_email(self, email):
        # Key from environment only; never echoed back to the client.
        key = os.environ.get("HIBP_API_KEY")
        if self._analyze is not None:
            return self._analyze(email, hibp_key=key)
        email_engine = importlib.import_module("grim_hunter.email_engine")
        return email_engine.analyze_email(email, hibp_key=key)


def _normalize_categories(raw):
    if raw is None:
        return None
    if isinstance(raw, str):
        categories = [c.strip() for c in raw.split(",") if c.strip()]
    elif isinstance(raw, (list, tuple)):
        categories = [str(c).strip() for c in raw if str(c).strip()]
    else:
        categories = [str(raw)]
    return categories or None


def _call_tool(name: str, arguments: dict, deps: _Deps) -> dict:
    """Execute one tool; returns the payload dict (sanitized by caller)."""
    if name == "hunt_username":
        username = arguments.get("username")
        if not username or not isinstance(username, str):
            raise ValueError("hunt_username requires a 'username' string")
        categories = _normalize_categories(arguments.get("categories"))
        results = deps.check_username(username, categories=categories)
        return build_report(username=username, username_results=results)

    if name == "hunt_email":
        email = arguments.get("email")
        if not email or not isinstance(email, str):
            raise ValueError("hunt_email requires an 'email' string")
        email_result = deps.analyze_email(email)
        return build_report(email_result=email_result)

    if name == "list_sites":
        sites = deps.load_sites()
        category = arguments.get("category")
        if category:
            try:
                filter_sites = importlib.import_module("grim_hunter.sites").filter_sites
                sites = filter_sites(sites, [category])
            except Exception:
                sites = [
                    s for s in sites
                    if str(s.get("category", "")).lower() == str(category).lower()
                ]
        trimmed = [
            {
                "name": s.get("name"),
                "category": s.get("category"),
                "url": s.get("url"),
            }
            for s in sites
            if isinstance(s, dict)
        ]
        return {"count": len(trimmed), "sites": trimmed}

    raise ValueError(f"unknown tool: {name}")


def _result(request_id, result) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id, code: int, message: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def handle_message(message, deps: _Deps | None = None) -> dict | None:
    """Handle one parsed JSON-RPC message; None means 'send no reply'."""
    deps = deps or _Deps()
    if not isinstance(message, dict):
        return _error(None, -32600, "Invalid Request")

    method = message.get("method")
    request_id = message.get("id")
    is_notification = "id" not in message

    if is_notification:
        # notifications/initialized and friends never get a reply.
        return None

    if method == "initialize":
        return _result(
            request_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": TOOLS})
    if method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        try:
            payload = _sanitize(_call_tool(name, arguments, deps))
            text = json.dumps(payload, default=str)
            return _result(
                request_id,
                {"content": [{"type": "text", "text": text}], "isError": False},
            )
        except Exception as exc:  # tool errors are results, not RPC errors
            return _result(
                request_id,
                {
                    "content": [{"type": "text", "text": f"error: {exc}"}],
                    "isError": True,
                },
            )
    return _error(request_id, -32601, f"Method not found: {method}")


def serve(stdin=None, stdout=None, check_username_fn=None,
          analyze_email_fn=None, load_sites_fn=None) -> None:
    """Serve newline-delimited JSON-RPC until stdin reaches EOF."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    deps = _Deps(check_username_fn, analyze_email_fn, load_sites_fn)

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = _error(None, -32700, "Parse error")
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
            continue
        response = handle_message(message, deps)
        if response is not None:
            stdout.write(json.dumps(response, default=str) + "\n")
            stdout.flush()
