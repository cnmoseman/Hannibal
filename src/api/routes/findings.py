"""Unified findings API — the findings-bridge control surface.

Collect (derive + reconcile candidate findings from every source), triage (list, promote,
flag), so the operator can explicitly PROMOTE which findings enter the Executive + Full reports.
The reports render `findings_store.list_findings(promoted_only=True)`; RAG ingests all findings.
"""
from __future__ import annotations

import os

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel

from src import findings_export, findings_store, findings_writeups
from src.config import get_config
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


class DefectDojoPushRequest(BaseModel):
    # Push only promoted findings by default (the report-worthy set). reimport uses
    # DefectDojo's reimport-scan so a re-push reconciles an existing test instead of
    # creating a duplicate.
    promoted_only: bool = True
    reimport: bool = False
    active: bool = True
    verified: bool = False


# Export formats -> (serializer media type, file extension).
_EXPORT_FORMATS = {"sarif": ("application/sarif+json", "sarif"),
                   "json": ("application/json", "json"),
                   "csv": ("text/csv", "csv")}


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


def _engagement_name(conn, engagement_id: str) -> str:
    """The engagement's display name (falls back to its id when unset)."""
    row = conn.execute("SELECT name FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    name = (dict(row).get("name") if row else "") or ""
    return name or engagement_id


def _enriched_scrubbed(engagement_id: str, *, promoted_only: bool, active_only: bool) -> list[dict]:
    """The exact list_findings + findings_writeups.enrich pipeline the triage/report views use,
    then secret-scrubbed so a credential in evidence/command never leaves the box in an export."""
    items = findings_store.list_findings(engagement_id, promoted_only=promoted_only,
                                         active_only=active_only)
    items = [findings_writeups.enrich(f) for f in items]
    return [findings_export._scrub(f) for f in items]


@router.get("/{engagement_id}/export")
async def export_findings(engagement_id: str, fmt: str = Query("json"),
                          promoted_only: bool = False, active_only: bool = True):
    """Stream a machine-readable export of the findings store (sarif | json | csv) as a
    download. Reuses the triage/report pipeline (list_findings + enrich) and scrubs secrets
    from free text before serializing."""
    fmt = (fmt or "json").lower()
    if fmt not in _EXPORT_FORMATS:
        raise HTTPException(status_code=400,
                            detail=f"fmt must be one of {sorted(_EXPORT_FORMATS)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        eng_name = _engagement_name(conn, engagement_id)
    findings = _enriched_scrubbed(engagement_id, promoted_only=promoted_only,
                                  active_only=active_only)
    meta = {"engagement_id": engagement_id, "engagement_name": eng_name}
    if fmt == "sarif":
        content = findings_export.to_sarif(findings, meta)
    elif fmt == "csv":
        content = findings_export.to_csv(findings)
    else:
        content = findings_export.to_json(findings, meta)
    media_type, ext = _EXPORT_FORMATS[fmt]
    return Response(
        content=content, media_type=media_type,
        headers={"Content-Disposition":
                 f'attachment; filename="hannibal_findings_{engagement_id}.{ext}"'},
    )


@router.post("/{engagement_id}/defectdojo")
async def push_to_defectdojo(engagement_id: str, body: DefectDojoPushRequest):
    """Push the engagement's findings (as SARIF) into a configured DefectDojo instance via its
    import/reimport-scan API. 400 when the integration is disabled/unconfigured or the API token
    env var is unset; 502 on a DefectDojo transport/HTTP error."""
    cfg = get_config().defectdojo
    if not cfg.enabled or not cfg.base_url.strip():
        raise HTTPException(status_code=400,
                            detail="DefectDojo integration is not enabled — configure it in Settings.")
    api_key = os.environ.get(cfg.api_key_env)
    if not api_key:
        raise HTTPException(status_code=400,
                            detail=f"DefectDojo API token not set (env {cfg.api_key_env}).")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        eng_name = _engagement_name(conn, engagement_id)
    findings = _enriched_scrubbed(engagement_id, promoted_only=body.promoted_only, active_only=True)
    meta = {"engagement_id": engagement_id, "engagement_name": eng_name}
    sarif_text = findings_export.to_sarif(findings, meta)

    from src.integrations.defectdojo import DefectDojoClient, DefectDojoError
    product_name = cfg.product_name.strip() or eng_name
    dd_engagement = cfg.engagement_name.strip() or eng_name
    try:
        with DefectDojoClient(cfg.base_url, api_key, verify_tls=cfg.verify_tls) as client:
            result = client.import_scan(
                sarif_text, product_name=product_name, engagement_name=dd_engagement,
                reimport=body.reimport, active=body.active, verified=body.verified,
                minimum_severity=cfg.minimum_severity, close_old_findings=cfg.close_old_findings,
                scan_type=cfg.scan_type)
    except DefectDojoError as e:
        raise HTTPException(status_code=502, detail=str(e))
    return {"pushed": len(findings), **result}
