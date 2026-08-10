"""Team Server (Command Post) API routes.

Turns this Hannibal instance into a multi-operator hub: other operators push
findings and activity over HTTP with per-operator API key auth. The tab shows
aggregated findings, metrics, and enrolled operators.
"""
from __future__ import annotations

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

from src.team_server import store

router = APIRouter(prefix="/api/team-server", tags=["team-server"])


# ── auth helper ──────────────────────────────────────────────────────────────

def _require_operator(x_operator_key: str = Header(...)) -> dict:
    op = store.authenticate(x_operator_key)
    if op is None:
        raise HTTPException(403, "Invalid operator key")
    return op


# ── config ───────────────────────────────────────────────────────────────────

@router.get("/status")
def status():
    enabled = store.is_enabled()
    operators = store.list_operators() if enabled else []
    return {"enabled": enabled, "operators": len(operators)}


@router.post("/enable")
def enable():
    store.set_enabled(True)
    return {"enabled": True}


@router.post("/disable")
def disable():
    store.set_enabled(False)
    return {"enabled": False}


# ── operator management ─────────────────────────────────────────────────────

class EnrollRequest(BaseModel):
    name: str


@router.get("/operators")
def list_operators():
    return store.list_operators()


@router.post("/operators")
def enroll_operator(req: EnrollRequest):
    if not req.name.strip():
        raise HTTPException(400, "Operator name is required")
    try:
        return store.enroll_operator(req.name.strip())
    except ValueError as e:
        raise HTTPException(409, str(e))


@router.delete("/operators/{op_id}")
def revoke_operator(op_id: str):
    if not store.revoke_operator(op_id):
        raise HTTPException(404, "Operator not found")
    return {"ok": True}


# ── ingest (operator push) ──────────────────────────────────────────────────

class PushRequest(BaseModel):
    engagement_id: str
    findings: list[dict] = []
    commands: list[dict] = []


@router.post("/v1/push")
def push(req: PushRequest, x_operator_key: str = Header(...)):
    op = _require_operator(x_operator_key)
    if not store.is_enabled():
        raise HTTPException(503, "Team server is not enabled")

    result: dict = {}
    if req.findings:
        result["findings"] = store.push_findings(
            op["id"], req.engagement_id, req.findings,
        )
    if req.commands:
        result["commands_stored"] = store.push_activity(
            op["id"], req.engagement_id, req.commands,
        )
    return result


# ── read (dashboard) ────────────────────────────────────────────────────────

@router.get("/findings")
def list_findings(engagement_id: str | None = None,
                  promoted_only: bool = False):
    return store.list_findings(engagement_id, promoted_only)


@router.get("/metrics")
def metrics(engagement_id: str | None = None):
    return store.get_metrics(engagement_id)


@router.get("/activity")
def activity(engagement_id: str | None = None, limit: int = 50):
    return store.list_activity(engagement_id, min(limit, 200))


class PromoteRequest(BaseModel):
    promoted: bool = True


@router.post("/findings/{engagement_id}/{fingerprint}/promote")
def promote(engagement_id: str, fingerprint: str, req: PromoteRequest):
    if not store.promote_finding(engagement_id, fingerprint, req.promoted):
        raise HTTPException(404, "Finding not found")
    return {"ok": True}
