"""Team Server (Command Post) API routes.

Turns this Hannibal instance into a multi-operator hub. Two trust zones:

  * `/v1/push` is the ONLY operator-facing endpoint — remote operators reach it
    over the network and authenticate with their per-operator API key.
  * Everything else (enroll/revoke operators, enable/disable the server, promote
    findings, the dashboard reads) is the host's OWN console. Those are gated by
    `_require_local` so only the Command Post host itself can manage the team —
    a remote operator can push findings but can never enroll themselves, revoke
    a teammate, or shut the server down.
"""
from __future__ import annotations

import ipaddress

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel

from src.team_server import store

router = APIRouter(prefix="/api/team-server", tags=["team-server"])


# ── auth helpers ─────────────────────────────────────────────────────────────

def _require_operator(x_operator_key: str = Header(...)) -> dict:
    op = store.authenticate(x_operator_key)
    if op is None:
        raise HTTPException(403, "Invalid operator key")
    return op


def _require_local(request: Request) -> None:
    """Restrict an endpoint to the Command Post host itself.

    The host drives these actions from its own browser, which reaches the backend
    over loopback (127.0.0.1 / ::1). Remote operators arrive on the LAN address, so
    requiring a loopback peer cleanly separates "the command server" from everyone
    who merely pushes to it. Access the console via localhost — not the machine's
    LAN address — or these calls are rejected. (No reverse proxy sits in front of
    this app; if one is ever added, it must not forward these paths.)

    Locality is a network boundary, not authentication: a co-located process on the
    host is also treated as trusted, the same as every other endpoint in this
    single-operator app. It closes the remote-operator hole, not local abuse.
    """
    peer = request.client.host if request.client else ""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        # No/garbage client info (e.g. a test client's synthetic host) → fail closed.
        raise HTTPException(403, "Restricted to the Command Post host (open the console on localhost)")
    # An IPv4 loopback delivered as an IPv4-mapped IPv6 (::ffff:127.0.0.1, any case
    # or compressed form) is loopback too — unwrap via ipv4_mapped (IPv6 only; falls
    # through to addr for plain IPv4), never string ops.
    base = getattr(addr, "ipv4_mapped", None) or addr
    if not base.is_loopback:
        raise HTTPException(403, "Restricted to the Command Post host (open the console on localhost)")


LocalOnly = Depends(_require_local)


# ── config (host only) ───────────────────────────────────────────────────────

@router.get("/status", dependencies=[LocalOnly])
def status():
    enabled = store.is_enabled()
    operators = store.list_operators() if enabled else []
    return {"enabled": enabled, "operators": len(operators)}


@router.post("/enable", dependencies=[LocalOnly])
def enable():
    store.set_enabled(True)
    return {"enabled": True}


@router.post("/disable", dependencies=[LocalOnly])
def disable():
    store.set_enabled(False)
    return {"enabled": False}


# ── operator management (host only) ──────────────────────────────────────────

class EnrollRequest(BaseModel):
    name: str


@router.get("/operators", dependencies=[LocalOnly])
def list_operators():
    return store.list_operators()


@router.post("/operators", dependencies=[LocalOnly])
def enroll_operator(req: EnrollRequest):
    if not req.name.strip():
        raise HTTPException(400, "Operator name is required")
    try:
        return store.enroll_operator(req.name.strip())
    except ValueError as e:
        raise HTTPException(409, str(e))


@router.delete("/operators/{op_id}", dependencies=[LocalOnly])
def revoke_operator(op_id: str):
    if not store.revoke_operator(op_id):
        raise HTTPException(404, "Operator not found")
    return {"ok": True}


# ── ingest (operator push — the one network-facing, key-gated endpoint) ──────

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


# ── read (dashboard — host only) ─────────────────────────────────────────────

@router.get("/findings", dependencies=[LocalOnly])
def list_findings(engagement_id: str | None = None,
                  promoted_only: bool = False):
    return store.list_findings(engagement_id, promoted_only)


@router.get("/metrics", dependencies=[LocalOnly])
def metrics(engagement_id: str | None = None):
    return store.get_metrics(engagement_id)


@router.get("/activity", dependencies=[LocalOnly])
def activity(engagement_id: str | None = None, limit: int = 50):
    return store.list_activity(engagement_id, max(1, min(limit, 200)))


class PromoteRequest(BaseModel):
    promoted: bool = True


@router.post("/findings/{engagement_id}/{fingerprint}/promote", dependencies=[LocalOnly])
def promote(engagement_id: str, fingerprint: str, req: PromoteRequest):
    if not store.promote_finding(engagement_id, fingerprint, req.promoted):
        raise HTTPException(404, "Finding not found")
    return {"ok": True}
