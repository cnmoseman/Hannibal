"""Team Server CLIENT API.

This Hannibal is a client of a remote Command Post: it pushes its own findings and
command log up over mTLS. These routes configure that connection and trigger a push.
They do NOT host a hub or manage a roster — enrollment/revocation live on the Command
Post (a separate service).

These are the operator's OWN local actions, and they're sensitive: the config holds
cert paths + operator id and the push exfiltrates findings + the command log. The app
can bind 0.0.0.0 (its default), so every route is gated to a loopback peer via
`_require_local` — the operator drives their client from localhost; a LAN peer gets
403 and cannot read the config, repoint the Command Post URL, or trigger a push.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from src.config import get_config
from src.team_server import sync
from src.team_server.client import PushError

router = APIRouter(prefix="/api/team-server", tags=["team-server"])

_CONFIG_PATH = Path("config.yaml")


def _require_local(request: Request) -> None:
    """Restrict a route to a loopback peer (127.0.0.1 / ::1 / ::ffff:127.*). The
    operator opens their console on localhost; a remote peer is rejected. Fails
    closed on missing/garbage peer info. (No reverse proxy sits in front; if one is
    added it must not forward these paths.)"""
    peer = request.client.host if request.client else ""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        raise HTTPException(403, "Restricted to this host (open Hannibal on localhost)")
    base = getattr(addr, "ipv4_mapped", None) or addr  # ipv4_mapped is IPv6-only
    if not base.is_loopback:
        raise HTTPException(403, "Restricted to this host (open Hannibal on localhost)")


LocalOnly = Depends(_require_local)


# ── connection config ────────────────────────────────────────────────────────

class CommandPostSettings(BaseModel):
    enabled: bool = False
    base_url: str = ""
    operator_id: str = ""
    client_cert: str = ""
    client_key: str = ""
    ca_cert: str = ""
    verify_tls: bool = True


class CommandPostSettingsUpdate(BaseModel):
    enabled: bool | None = None
    base_url: str | None = None
    operator_id: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    ca_cert: str | None = None
    verify_tls: bool | None = None


def _current() -> CommandPostSettings:
    cp = get_config().command_post
    return CommandPostSettings(
        enabled=cp.enabled, base_url=cp.base_url, operator_id=cp.operator_id,
        client_cert=cp.client_cert, client_key=cp.client_key, ca_cert=cp.ca_cert,
        verify_tls=cp.verify_tls,
    )


@router.get("/config", response_model=CommandPostSettings, dependencies=[LocalOnly])
def get_cp_config() -> CommandPostSettings:
    return _current()


@router.patch("/config", response_model=CommandPostSettings, dependencies=[LocalOnly])
def update_cp_config(payload: CommandPostSettingsUpdate) -> CommandPostSettings:
    updates = payload.model_dump(exclude_none=True)
    if not updates:
        return _current()
    if not _CONFIG_PATH.exists():
        raise HTTPException(500, "config.yaml not found")

    with open(_CONFIG_PATH, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    section = dict(raw.get("command_post") or {})
    for k, v in updates.items():
        section[k] = v.strip() if isinstance(v, str) else v
    raw["command_post"] = section

    tmp = _CONFIG_PATH.with_suffix(".yaml.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        yaml.safe_dump(raw, f, sort_keys=False, default_flow_style=False)
    tmp.replace(_CONFIG_PATH)
    return _current()


# ── test + push ──────────────────────────────────────────────────────────────

@router.post("/test", dependencies=[LocalOnly])
def test_connection() -> dict:
    """Probe the Command Post's /healthz over mTLS with the saved config."""
    try:
        health = sync.test_connection(get_config().command_post)
        return {"reachable": True, "healthz": health}
    except PushError as e:
        return {"reachable": False, "error": str(e)}


class PushRequest(BaseModel):
    engagement_id: str


@router.post("/push", dependencies=[LocalOnly])
def push(req: PushRequest) -> dict:
    """Push this engagement's findings + executed-command log to the Command Post."""
    if not req.engagement_id:
        raise HTTPException(400, "engagement_id is required")
    res = sync.run_once(get_config().command_post, req.engagement_id)
    return sync.result_payload(res)


@router.get("/status", dependencies=[LocalOnly])
def status(engagement_id: str) -> dict:
    """Last persisted sync result for an engagement (null if never synced)."""
    return {"engagement_id": engagement_id, "sync": sync.get_status(engagement_id)}
