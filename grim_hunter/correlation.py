"""Correlation / risk scoring for GRIM OSINT Hunter.

Pure stdlib. Combines username-check results and (optionally) an
email-analysis result into a single report dict consumed by
:mod:`grim_hunter.report` and the CLI/MCP layers.

Input shapes (from teammate modules):
- username_results: list[dict{site, category, url,
  status: found|not_found|unknown|blocked, http_status, confidence, detail}]
- email_result: dict{email, valid, domain, disposable, mx, spf, dmarc,
  gravatar, username_candidates, github,
  breaches{status, items[{name, date, data_classes, pwn_count}]},
  pastes, risk_score, risk_reasons}
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

_STATUSES = ("found", "not_found", "unknown", "blocked")


def _clamp_score(value: Any) -> float:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, min(100.0, score))


def _breach_items(email_result: dict | None) -> list[dict]:
    if not isinstance(email_result, dict):
        return []
    breaches = email_result.get("breaches")
    items: Any = []
    if isinstance(breaches, dict):
        items = breaches.get("items") or []
    elif isinstance(breaches, list):  # tolerate a bare list shape
        items = breaches
    normalized = []
    for item in items:
        if not isinstance(item, dict):
            continue
        data_classes = item.get("data_classes") or []
        if isinstance(data_classes, str):
            data_classes = [data_classes]
        normalized.append(
            {
                "name": item.get("name") or "Unknown breach",
                "date": item.get("date") or "",
                "data_classes": list(data_classes),
                "pwn_count": item.get("pwn_count"),
            }
        )
    # Chronological; undated breaches go last.
    normalized.sort(key=lambda b: (not b["date"], str(b["date"])))
    return normalized


def build_report(
    username: str | None = None,
    username_results: list[dict] | None = None,
    email_result: dict | None = None,
) -> dict:
    """Build the unified identity report.

    Risk model (0-100, capped):
    - email contribution: the email engine's ``risk_score`` when present
      (it already accounts for breaches/disposable/auth posture); if the
      email result carries breaches but no score, a breach bonus of
      10 points per breach (max 30) is used instead.
    - profile exposure: +4 per found public profile, max +40
      (10+ linked profiles = maximum exposure contribution).
    Total is capped at 100 and every contribution is explained in
    ``risk_reasons``.
    """
    results = [r for r in (username_results or []) if isinstance(r, dict)]

    summary = {"checked": len(results)}
    for status in _STATUSES:
        summary[status] = sum(1 for r in results if r.get("status") == status)

    linked = [r for r in results if r.get("status") == "found"]
    linked.sort(key=lambda r: (str(r.get("category") or ""), str(r.get("site") or "")))

    timeline = _breach_items(email_result)
    summary["breach_count"] = len(timeline)

    email = None
    if isinstance(email_result, dict):
        email = email_result.get("email")

    # --- risk -------------------------------------------------------------
    reasons: list[str] = []
    email_risk = 0.0
    if isinstance(email_result, dict):
        if email_result.get("risk_score") is not None:
            email_risk = _clamp_score(email_result.get("risk_score"))
            if email_risk:
                reasons.append(f"Email risk score {email_risk:.0f}/100 from email analysis")
        elif timeline:
            email_risk = min(30.0, 10.0 * len(timeline))
            reasons.append(
                f"{len(timeline)} known breach(es) for this email "
                f"(+{email_risk:.0f} risk)"
            )
        for reason in email_result.get("risk_reasons") or []:
            text = str(reason).strip()
            if text and text not in reasons:
                reasons.append(text)
        if email_result.get("disposable"):
            text = "Email domain is a disposable/temporary provider"
            if text not in reasons:
                reasons.append(text)

    found = summary["found"]
    exposure = min(40.0, 4.0 * found)
    if found:
        reasons.append(
            f"{found} public profile(s) found across {summary['checked']} "
            f"checked site(s) (+{exposure:.0f} exposure risk)"
        )
    if timeline and isinstance(email_result, dict) and email_result.get("risk_score") is not None:
        reasons.append(f"Email appears in {len(timeline)} known breach(es)")
    if not reasons:
        reasons.append("No significant exposure signals found")

    risk_score = int(round(min(100.0, email_risk + exposure)))

    return {
        "identity": {"username": username, "email": email},
        "summary": summary,
        "linked_profiles": linked,
        "breach_timeline": timeline,
        "risk_score": risk_score,
        "risk_reasons": reasons,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        # Raw inputs retained for renderers / JSON consumers.
        "username_results": results,
        "email_result": email_result,
    }
