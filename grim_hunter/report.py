"""Report rendering for GRIM OSINT Hunter: HTML, CSV, terminal text.

Pure stdlib. The HTML report is fully self-contained (inline CSS, no
external assets, no JavaScript) in a dark terminal-green
MirzaCyberHub style. Every dynamic value is passed through
:func:`html.escape`, so attacker-controlled usernames/site names
cannot inject markup (XSS-safe).
"""
from __future__ import annotations

import csv
import html
import io
from typing import Any
from urllib.parse import urlparse

_CSV_FIELDS = ["site", "category", "url", "status", "http_status", "confidence", "detail"]


def _e(value: Any) -> str:
    """Escape any dynamic value for HTML text/attribute context."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _safe_href(url: Any) -> str:
    """Only http(s) URLs become links; anything else is neutralised."""
    text = str(url or "")
    try:
        scheme = urlparse(text).scheme.lower()
    except ValueError:
        return "#"
    if scheme not in ("http", "https"):
        return "#"
    return html.escape(text, quote=True)


def _risk_label(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


_CSS = """
:root{--bg:#050807;--panel:#0a0f0c;--panel2:#0d1410;--line:#1d3325;
--green:#00ff88;--green-dim:#37c978;--text:#d7ffe6;--muted:#7fae8f;
--amber:#ffcc00;--red:#ff4466;--mono:'JetBrains Mono',Consolas,Menlo,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--mono);
padding:32px 16px;line-height:1.55}
.wrap{max-width:960px;margin:0 auto}
header{border:1px solid var(--line);background:var(--panel);padding:24px;
border-radius:10px;box-shadow:0 0 32px rgba(0,255,136,.08)}
h1{margin:0;font-size:26px;letter-spacing:2px;color:var(--green)}
h1 .skull{color:var(--text)}
.tagline{color:var(--muted);margin-top:6px;font-size:13px;letter-spacing:1px}
h2{color:var(--green);font-size:16px;letter-spacing:2px;margin:28px 0 12px;
text-transform:uppercase}
.panel{border:1px solid var(--line);background:var(--panel);border-radius:10px;
padding:18px 20px}
.identity{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.identity .k{color:var(--muted);font-size:11px;letter-spacing:2px;text-transform:uppercase}
.identity .v{font-size:17px;word-break:break-all}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px}
.card{border:1px solid var(--line);background:var(--panel2);border-radius:8px;
padding:14px;text-align:center}
.card .n{font-size:28px;color:var(--green)}
.card .l{color:var(--muted);font-size:11px;letter-spacing:2px;text-transform:uppercase}
.risk{display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.risk .score{font-size:44px;color:var(--green)}
.risk .label{letter-spacing:3px;color:var(--amber)}
.meter{flex:1;min-width:200px;height:12px;background:#12241a;border-radius:6px;overflow:hidden}
.meter>div{height:100%;background:linear-gradient(90deg,var(--green-dim),var(--green))}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);
vertical-align:top;word-break:break-word}
th{color:var(--muted);font-size:11px;letter-spacing:2px;text-transform:uppercase}
a{color:var(--green);text-decoration:none}
a:hover{text-decoration:underline}
.badge{display:inline-block;padding:1px 8px;border:1px solid var(--green-dim);
border-radius:99px;color:var(--green);font-size:12px}
ul{margin:0;padding-left:20px}
.empty{color:var(--muted)}
footer{margin-top:32px;color:var(--muted);font-size:12px;text-align:center;letter-spacing:1px}
""".strip()


def render_html(report: dict) -> str:
    """Render a self-contained HTML report. All dynamic data is escaped."""
    report = report if isinstance(report, dict) else {}
    identity = report.get("identity") or {}
    summary = report.get("summary") or {}
    linked = report.get("linked_profiles") or []
    timeline = report.get("breach_timeline") or []
    reasons = report.get("risk_reasons") or []
    try:
        risk = max(0, min(100, int(report.get("risk_score") or 0)))
    except (TypeError, ValueError):
        risk = 0

    cards = "".join(
        f'<div class="card"><div class="n">{_e(summary.get(key, 0))}</div>'
        f'<div class="l">{_e(label)}</div></div>'
        for key, label in (
            ("checked", "Checked"),
            ("found", "Found"),
            ("not_found", "Not found"),
            ("unknown", "Unknown"),
            ("blocked", "Blocked"),
            ("breach_count", "Breaches"),
        )
    )

    if linked:
        rows = "".join(
            "<tr>"
            f"<td>{_e(p.get('site'))}</td>"
            f"<td>{_e(p.get('category'))}</td>"
            f'<td><a href="{_safe_href(p.get("url"))}" rel="noopener noreferrer">'
            f"{_e(p.get('url'))}</a></td>"
            f"<td>{_e(p.get('http_status'))}</td>"
            f"<td>{_e(p.get('confidence'))}</td>"
            "</tr>"
            for p in linked
            if isinstance(p, dict)
        )
        profiles_html = (
            "<table><thead><tr><th>Site</th><th>Category</th><th>URL</th>"
            "<th>HTTP</th><th>Confidence</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    else:
        profiles_html = '<p class="empty">No linked profiles found.</p>'

    if timeline:
        rows = "".join(
            "<tr>"
            f"<td>{_e(b.get('date'))}</td>"
            f"<td>{_e(b.get('name'))}</td>"
            f"<td>{_e(', '.join(str(c) for c in (b.get('data_classes') or [])))}</td>"
            f"<td>{_e(b.get('pwn_count'))}</td>"
            "</tr>"
            for b in timeline
            if isinstance(b, dict)
        )
        breaches_html = (
            "<table><thead><tr><th>Date</th><th>Breach</th>"
            "<th>Data classes</th><th>Accounts</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    else:
        breaches_html = '<p class="empty">No known breaches.</p>'

    reasons_html = (
        "<ul>" + "".join(f"<li>{_e(r)}</li>" for r in reasons) + "</ul>"
        if reasons
        else '<p class="empty">No risk reasons recorded.</p>'
    )

    username = identity.get("username") or "—"
    email = identity.get("email") or "—"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GRIM OSINT Hunter — {_e(username)}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
<header>
<h1><span class="skull">&#9760;</span> GRIM OSINT HUNTER</h1>
<div class="tagline">MIRZA CYBERHUB — ENGINEER THE IMPOSSIBLE</div>
</header>

<h2>Identity</h2>
<div class="panel identity">
<div><div class="k">Username</div><div class="v">{_e(username)}</div></div>
<div><div class="k">Email</div><div class="v">{_e(email)}</div></div>
<div><div class="k">Generated</div><div class="v">{_e(report.get('generated_at'))}</div></div>
</div>

<h2>Summary</h2>
<div class="cards">{cards}</div>

<h2>Risk</h2>
<div class="panel risk">
<div class="score">{risk}</div>
<div>
<div class="label">{_risk_label(risk)} RISK</div>
<div class="meter"><div style="width:{risk}%"></div></div>
</div>
</div>
<div class="panel" style="margin-top:12px">{reasons_html}</div>

<h2>Linked Profiles ({len(linked)})</h2>
<div class="panel">{profiles_html}</div>

<h2>Breach Timeline ({len(timeline)})</h2>
<div class="panel">{breaches_html}</div>

<footer>GRIM OSINT HUNTER · MIRZA CYBERHUB · Security · Systems · Intelligence · Automation</footer>
</div>
</body>
</html>
"""


def render_csv(username_results: list[dict] | None) -> str:
    """Render username-check results as CSV text (header always present)."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for result in username_results or []:
        if isinstance(result, dict):
            writer.writerow({field: result.get(field, "") for field in _CSV_FIELDS})
    return buffer.getvalue()


def terminal_summary(report: dict) -> str:
    """Plain-text summary suitable for a terminal (no ANSI codes)."""
    report = report if isinstance(report, dict) else {}
    identity = report.get("identity") or {}
    summary = report.get("summary") or {}
    linked = report.get("linked_profiles") or []
    timeline = report.get("breach_timeline") or []
    reasons = report.get("risk_reasons") or []
    try:
        risk = max(0, min(100, int(report.get("risk_score") or 0)))
    except (TypeError, ValueError):
        risk = 0

    lines = [
        "=" * 60,
        "GRIM OSINT HUNTER — MIRZA CYBERHUB",
        "=" * 60,
        f"Username : {identity.get('username') or '-'}",
        f"Email    : {identity.get('email') or '-'}",
        f"Generated: {report.get('generated_at') or '-'}",
        "",
        (
            f"Checked: {summary.get('checked', 0)}  "
            f"Found: {summary.get('found', 0)}  "
            f"Not found: {summary.get('not_found', 0)}  "
            f"Unknown: {summary.get('unknown', 0)}  "
            f"Blocked: {summary.get('blocked', 0)}  "
            f"Breaches: {summary.get('breach_count', 0)}"
        ),
        f"Risk score: {risk}/100 ({_risk_label(risk)})",
    ]
    for reason in reasons:
        lines.append(f"  - {reason}")

    lines.append("")
    lines.append(f"Linked profiles ({len(linked)}):")
    if linked:
        for profile in linked:
            if isinstance(profile, dict):
                lines.append(
                    f"  [{profile.get('category') or '?'}] "
                    f"{profile.get('site') or '?'} — {profile.get('url') or ''}"
                )
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"Breach timeline ({len(timeline)}):")
    if timeline:
        for breach in timeline:
            if isinstance(breach, dict):
                classes = ", ".join(str(c) for c in (breach.get("data_classes") or []))
                lines.append(
                    f"  {breach.get('date') or '????-??-??'}  "
                    f"{breach.get('name') or 'Unknown breach'}"
                    + (f"  ({classes})" if classes else "")
                )
    else:
        lines.append("  (none)")

    lines.append("=" * 60)
    return "\n".join(lines) + "\n"
