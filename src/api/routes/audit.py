"""Audit log and pending command endpoints."""
from __future__ import annotations

from fastapi import APIRouter

from src.api.models import AuditEntry
from src.safeguards import audit_trail

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("/{engagement_id}", response_model=list[AuditEntry])
def get_audit_log(
    engagement_id: str,
    limit: int = 50,
    offset: int = 0,
    q: str | None = None,
    event_types: str | None = None,
):
    """One page of audit rows. `offset` pages through the full log; `q` searches the whole log
    server-side (not just the loaded page); `event_types` is a comma-separated view filter."""
    ets = [e for e in (event_types or "").split(",") if e] or None
    rows = audit_trail.get_audit_log(
        engagement_id, limit=limit, offset=offset, q=(q or None), event_types=ets)
    return [AuditEntry(**r) for r in rows]
