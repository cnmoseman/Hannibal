"""Audit log and pending command endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from src.api.models import AuditEntry, CommandDecision, PendingCommand
from src.database import get_conn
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


@router.get("/{engagement_id}/pending", response_model=list[PendingCommand])
def get_pending_commands(engagement_id: str):
    rows = audit_trail.get_pending_commands(engagement_id)
    return [PendingCommand(**r) for r in rows]


@router.post("/decide", status_code=200)
def decide_command(decision: CommandDecision):
    """Operator approves or rejects a pending command."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM pending_commands WHERE id=? AND engagement_id=?",
            (decision.pending_id, decision.engagement_id),
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Pending command not found")

    row_dict = dict(row)
    if row_dict["status"] != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"Command already in state: {row_dict['status']}",
        )

    if decision.approved:
        audit_trail.record_approved(
            decision.engagement_id,
            decision.pending_id,
            row_dict["agent_name"],
            row_dict["command"],
        )
        return {"status": "approved", "pending_id": decision.pending_id}
    else:
        audit_trail.record_rejected(
            decision.engagement_id,
            decision.pending_id,
            row_dict["agent_name"],
            row_dict["command"],
        )
        return {"status": "rejected", "pending_id": decision.pending_id}
