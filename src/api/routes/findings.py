"""Unified findings API — the findings-bridge control surface.

Collect (derive + reconcile candidate findings from every source), triage (list, promote,
flag), so the operator can explicitly PROMOTE which findings enter the Executive + Full reports.
The reports render `findings_store.list_findings(promoted_only=True)`; RAG ingests all findings.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from src import findings_store, findings_writeups
from src.database import get_conn

router = APIRouter(prefix="/api/findings", tags=["findings"])

# Orthogonal triage flags the operator can toggle (DefectDojo-style, not one status enum).
_FLAGS = {"verified", "false_positive", "risk_accepted", "mitigated", "out_of_scope",
          "do_not_reactivate", "active"}


class PromoteRequest(BaseModel):
    ids: list[int]
    promoted: bool = True


class ManualFinding(BaseModel):
    title: str
    severity: str = "info"
    asset: str = ""
    endpoint: str = ""
    description: str = ""
    remediation: str = ""
    category: str = "finding"
    cvss: float | None = None
    promoted: bool = True


class FlagRequest(BaseModel):
    id: int
    flag: str
    value: bool = True


class ExploitableRequest(BaseModel):
    id: int
    # tri-state: True = exploitable, False = not exploitable, None = clear/unassessed.
    exploitable: bool | None = None


def _require_engagement(conn, engagement_id: str) -> None:
    if not conn.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone():
        raise HTTPException(status_code=404, detail="Engagement not found")


def _schedule_intel_reindex(engagement_id: str) -> None:
    """Refresh the intel index after a findings mutation so chat memory sees it (ADR 0007/0009).
    Best-effort and non-blocking — the debounced worker coalesces bursts; a disabled embedder
    (HANNIBAL_DISABLE_INTEL_RAG) makes this a no-op. Never let a reindex failure fail the write."""
    try:
        from src.rag.store import schedule_reindex
        schedule_reindex(engagement_id)
    except Exception:  # pragma: no cover - reindex is advisory
        pass


@router.post("/{engagement_id}/collect")
async def collect_findings(engagement_id: str):
    """Derive candidate findings from the active funnel + passive OSINT and reconcile them into
    the store. Idempotent — returns {new, updated, reactivated, candidates, total}."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
    result = findings_store.collect(engagement_id)
    _schedule_intel_reindex(engagement_id)
    return result


@router.get("/{engagement_id}")
async def list_findings(engagement_id: str, promoted_only: bool = False, active_only: bool = True):
    """Findings for triage/report, most-severe first."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
    items = findings_store.list_findings(engagement_id, promoted_only=promoted_only,
                                         active_only=active_only)
    # Fill missing remediation/description from the writeup library at read time (never mutates
    # the stored rows — the finding's own text always wins).
    items = [findings_writeups.enrich(f) for f in items]
    return {"findings": items, "rollup": findings_store.severity_rollup(items)}


@router.post("/{engagement_id}/manual")
async def add_manual_finding(engagement_id: str, body: ManualFinding):
    """Add an operator-authored finding to the store (promoted into the reports by default)."""
    if not body.title.strip():
        raise HTTPException(status_code=400, detail="title is required")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
    result = findings_store.add_manual(
        engagement_id, title=body.title, severity=body.severity, asset=body.asset,
        endpoint=body.endpoint, description=body.description, remediation=body.remediation,
        category=body.category, cvss=body.cvss, promoted=body.promoted)
    _schedule_intel_reindex(engagement_id)
    return result


@router.post("/{engagement_id}/promote")
async def promote_findings(engagement_id: str, body: PromoteRequest):
    """Promote/unpromote findings into the reports (explicit operator gate)."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
    changed = findings_store.set_promoted(engagement_id, body.ids, body.promoted)
    _schedule_intel_reindex(engagement_id)
    return {"changed": changed, "promoted": body.promoted}


@router.post("/{engagement_id}/flag")
async def flag_finding(engagement_id: str, body: FlagRequest):
    """Toggle one orthogonal triage flag on a finding (verified / false_positive / risk_accepted /
    mitigated / out_of_scope / do_not_reactivate / active). Human triage is sticky across re-collects."""
    if body.flag not in _FLAGS:
        raise HTTPException(status_code=400, detail=f"unknown flag: {body.flag}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        # A retraction-relevant flag change (active / false_positive / out_of_scope) also
        # bumps a monotonic status_updated_at, so the Command Post push idempotency key for
        # this finding changes — active -> withdrawn -> re-active are three distinct events.
        # Other flags leave the stamp alone so an un-rescanned finding keeps a stable key.
        if body.flag in ("active", "false_positive", "out_of_scope"):
            cur = conn.execute(
                f"UPDATE findings SET {body.flag}=?, status_updated_at=? WHERE engagement_id=? AND id=?",
                (1 if body.value else 0, findings_store._now(), engagement_id, body.id))
        else:
            cur = conn.execute(
                f"UPDATE findings SET {body.flag}=? WHERE engagement_id=? AND id=?",
                (1 if body.value else 0, engagement_id, body.id))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Finding not found")
    return {"id": body.id, "flag": body.flag, "value": body.value}


@router.post("/{engagement_id}/exploitable")
async def set_exploitable(engagement_id: str, body: ExploitableRequest):
    """Mark a CVE/finding as exploitable (true), not exploitable (false), or clear the
    assessment (null). Tri-state and sticky across re-collects (not in _MUTABLE), so a
    re-collect never overwrites the operator's exploitability call."""
    val = None if body.exploitable is None else (1 if body.exploitable else 0)
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        cur = conn.execute(
            "UPDATE findings SET exploitable=? WHERE engagement_id=? AND id=?",
            (val, engagement_id, body.id))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Finding not found")
    _schedule_intel_reindex(engagement_id)
    return {"id": body.id, "exploitable": body.exploitable}
