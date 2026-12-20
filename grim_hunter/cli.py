"""Command-line interface for GRIM OSINT Hunter.

Subcommands: username / email / hunt / sites / mcp.

Teammate modules (sites, engine, email_engine) are imported lazily at
call time so this module imports cleanly on its own and tests can
inject fakes via ``sys.modules``. The HIBP API key is read ONLY from
the ``HIBP_API_KEY`` environment variable — never from a CLI argument,
and it is never printed.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

from .correlation import build_report
from .report import render_csv, render_html, terminal_summary

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --------------------------------------------------------------------------
# Lazy teammate-module access
# --------------------------------------------------------------------------
def _module(name: str):
    return importlib.import_module(f"grim_hunter.{name}")


def _validate_username(username: str) -> bool:
    try:
        validator = getattr(_module("engine"), "validate_username", None)
    except ImportError:
        validator = None
    if callable(validator):
        return bool(validator(username))
    return bool(username) and bool(_USERNAME_RE.match(username))


def _validate_email(email: str) -> bool:
    try:
        validator = getattr(_module("email_engine"), "validate_email", None)
    except ImportError:
        validator = None
    if callable(validator):
        return bool(validator(email))
    return bool(email) and bool(_EMAIL_RE.match(email))


def _check_username(username, categories=None, workers=20, variants=False):
    sites_mod = _module("sites")
    engine = _module("engine")
    sites = sites_mod.load_sites()
    return engine.check_username(
        username,
        sites,
        categories=categories,
        workers=workers,
        variants=variants,
    )


def _analyze_email(email):
    email_engine = _module("email_engine")
    # Key from environment only; never a CLI arg, never printed.
    return email_engine.analyze_email(email, hibp_key=os.environ.get("HIBP_API_KEY"))


def _parse_categories(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    categories = [c.strip() for c in raw.split(",") if c.strip()]
    return categories or None


def _candidate_names(email_result, limit=3) -> list[str]:
    names: list[str] = []
    if isinstance(email_result, dict):
        for candidate in email_result.get("username_candidates") or []:
            if isinstance(candidate, dict):
                name = candidate.get("username") or candidate.get("name")
            else:
                name = candidate
            if name and str(name) not in names:
                names.append(str(name))
    return names[:limit]


# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------
def _emit(report: dict, args) -> int:
    """Write optional report/CSV files, then print JSON or terminal text."""
    report_path = getattr(args, "report", None)
    if report_path:
        Path(report_path).write_text(render_html(report), encoding="utf-8")
        print(f"HTML report written: {report_path}", file=sys.stderr)
    csv_path = getattr(args, "csv", None)
    if csv_path:
        Path(csv_path).write_text(
            render_csv(report.get("username_results") or []), encoding="utf-8"
        )
        print(f"CSV written: {csv_path}", file=sys.stderr)
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, default=str))
    else:
        print(terminal_summary(report), end="")
    return 0


def _error(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


# --------------------------------------------------------------------------
# Subcommands
# --------------------------------------------------------------------------
def _cmd_username(args) -> int:
    if not _validate_username(args.name):
        return _error(f"invalid username: {args.name!r}")
    if args.workers < 1:
        return _error("--workers must be >= 1")
    results = _check_username(
        args.name,
        categories=_parse_categories(args.categories),
        workers=args.workers,
        variants=args.variants,
    )
    return _emit(build_report(username=args.name, username_results=results), args)


def _cmd_email(args) -> int:
    if not _validate_email(args.address):
        return _error(f"invalid email address: {args.address!r}")
    email_result = _analyze_email(args.address)
    return _emit(build_report(email_result=email_result), args)


def _cmd_hunt(args) -> int:
    if not args.username and not args.email:
        return _error("hunt requires --username and/or --email")
    if args.username and not _validate_username(args.username):
        return _error(f"invalid username: {args.username!r}")
    if args.email and not _validate_email(args.email):
        return _error(f"invalid email address: {args.email!r}")
    if args.workers < 1:
        return _error("--workers must be >= 1")

    categories = _parse_categories(args.categories)
    email_result = _analyze_email(args.email) if args.email else None

    results: list[dict] = []
    username = args.username
    if username:
        results.extend(
            _check_username(
                username,
                categories=categories,
                workers=args.workers,
                variants=args.variants,
            )
        )
    if args.cross_check and email_result is not None:
        for candidate in _candidate_names(email_result):
            if candidate == username or not _validate_username(candidate):
                continue
            if username is None:
                username = candidate
            results.extend(
                _check_username(
                    candidate,
                    categories=categories,
                    workers=args.workers,
                    variants=args.variants,
                )
            )

    report = build_report(
        username=username,
        username_results=results,
        email_result=email_result,
    )
    return _emit(report, args)


def _cmd_sites(args) -> int:
    sites = _module("sites").load_sites()
    print(f"Total sites: {len(sites)}")
    if args.categories:
        counts = Counter(str(s.get("category") or "uncategorized") for s in sites)
        print("Categories:")
        for category in sorted(counts):
            print(f"  {category}: {counts[category]}")
    if args.list or not args.categories:
        for site in sites:
            print(
                f"{site.get('name', '?')}\t"
                f"{site.get('category', '?')}\t"
                f"{site.get('url', '')}"
            )
    return 0


def _cmd_mcp(args) -> int:
    from .mcp_server import serve

    serve()
    return 0


# --------------------------------------------------------------------------
# Parser / entry point
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grim-hunter",
        description="GRIM OSINT Hunter — username & email OSINT (MirzaCyberHub)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_output(p, csv=False):
        p.add_argument("--json", action="store_true", help="print JSON to stdout")
        p.add_argument(
            "--report",
            nargs="?",
            const="grim-report.html",
            default=None,
            metavar="OUT.html",
            help="write a self-contained HTML report",
        )
        if csv:
            p.add_argument(
                "--csv",
                nargs="?",
                const="grim-results.csv",
                default=None,
                metavar="OUT.csv",
                help="write username results as CSV",
            )

    p_user = sub.add_parser("username", help="hunt a username across sites")
    p_user.add_argument("name", help="username to check")
    p_user.add_argument("--categories", help="comma-separated categories")
    p_user.add_argument("--variants", action="store_true", help="also check variants")
    p_user.add_argument("--workers", type=int, default=20)
    add_output(p_user, csv=True)
    p_user.set_defaults(func=_cmd_username)

    p_email = sub.add_parser("email", help="analyze an email address")
    p_email.add_argument("address", help="email address to analyze")
    add_output(p_email)
    p_email.set_defaults(func=_cmd_email)

    p_hunt = sub.add_parser("hunt", help="combined username + email hunt")
    p_hunt.add_argument("--username")
    p_hunt.add_argument("--email")
    p_hunt.add_argument("--categories", help="comma-separated categories")
    p_hunt.add_argument("--variants", action="store_true", help="also check variants")
    p_hunt.add_argument("--workers", type=int, default=20)
    p_hunt.add_argument(
        "--cross-check",
        action="store_true",
        help="also check top username candidates derived from the email",
    )
    add_output(p_hunt, csv=True)
    p_hunt.set_defaults(func=_cmd_hunt)

    p_sites = sub.add_parser("sites", help="list supported sites")
    p_sites.add_argument("--list", action="store_true", help="list all sites")
    p_sites.add_argument("--categories", action="store_true", help="show category counts")
    p_sites.set_defaults(func=_cmd_sites)

    p_mcp = sub.add_parser("mcp", help="run the MCP server over stdio")
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ImportError as exc:
        print(f"error: missing component: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
