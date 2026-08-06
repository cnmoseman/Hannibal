"""Authorization gate for engagement phishing campaigns.

Phishing is an active, intrusive, outward-facing technique. Two hard constraints,
both enforced here so the API, the scope check, and the UI share one source of truth:

  1. Engagement-type ceiling — permitted ONLY on `pentest` / `red_team` engagements.
     `vuln_assessment` is a passive Tier-1 engagement and may NOT run phishing
     (mirrors the autopilot tier ceiling, ADR 0006).
  2. Authorization artifacts — a campaign cannot exist on the engagement record
     unless the engagement carries proof of authorization (SOW reference, the
     client signatory who authorized it, and a rules-of-engagement document).

This gate validates structure; it never authors lure content. The operator
supplies the approved pretext under the engagement.
"""
from __future__ import annotations

# Engagement types cleared for active social-engineering work.
PHISHING_ALLOWED_TYPES = frozenset({"pentest", "red_team"})

# Absent engagement_type defaults to pentest (old rows predate the field).
_DEFAULT_TYPE = "pentest"

# Authorization artifacts that must accompany any campaign on the record.
REQUIRED_AUTH_FIELDS = ("sow_reference", "authorized_by", "roe_document")


def phishing_allowed_for(engagement_type: str | None) -> bool:
    """True if this engagement type may run phishing campaigns at all."""
    return (engagement_type or _DEFAULT_TYPE) in PHISHING_ALLOWED_TYPES


def authorization_errors(scope_json: dict) -> list[str]:
    """Every requirement for phishing to be permitted, checked unconditionally.

    Returns human-readable errors (empty == authorized): engagement-type ceiling,
    the `authorized` flag, and each required authorization artifact. This is the
    strict checker; callers decide *when* to apply it.
    """
    phishing = (scope_json or {}).get("phishing") or {}
    errors: list[str] = []

    etype = (scope_json or {}).get("engagement_type") or _DEFAULT_TYPE
    if not phishing_allowed_for(etype):
        errors.append(
            f"phishing campaigns are only permitted on pentest or red_team "
            f"engagements (this engagement is '{etype}')"
        )
    if not phishing.get("authorized"):
        errors.append("phishing requires authorized=true on the engagement")
    for field in REQUIRED_AUTH_FIELDS:
        if not str(phishing.get(field) or "").strip():
            errors.append(f"phishing authorization requires '{field}'")
    return errors


def validate_phishing(scope_json: dict) -> list[str]:
    """CRUD-time validation of an engagement's phishing block.

    A no-op until the engagement actually has phishing activity (a campaign on the
    record or an explicit `authorized` flag) — an engagement with no phishing block
    is unaffected. Once there IS activity, full authorization is required.
    """
    phishing = (scope_json or {}).get("phishing") or {}
    has_activity = bool(phishing.get("campaigns")) or bool(phishing.get("authorized"))
    if not has_activity:
        return []
    return authorization_errors(scope_json)


def require_authorized(scope_json: dict) -> list[str]:
    """Launch-time gate: full authorization is ALWAYS required to run a campaign,
    even if the engagement record carries no phishing block yet."""
    return authorization_errors(scope_json)
