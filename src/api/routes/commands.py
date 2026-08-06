"""Command execution endpoints with scope gating and streaming."""
from __future__ import annotations

import json
import shutil

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from typing import Optional

from src.config import get_config
from src.database import get_conn
from src.safeguards import sudo_session
from src.execution import get_execution_provider
from src.tools import registry as tool_registry

router = APIRouter(prefix="/api/commands", tags=["commands"])


def _resolve_operator(agent_name: str) -> str:
    """Map the operator-tab default ('operator') or a blank to the CONFIGURED operator
    name (config.operator.name), so hand-run commands are stamped with the operator's real
    identity in the audit log. An explicit named agent (chat/autopilot) is kept as-is."""
    a = (agent_name or "").strip()
    if a and a != "operator":
        return a
    return (get_config().operator.name or "operator").strip() or "operator"


class RunCommandRequest(BaseModel):
    engagement_id: str
    command: str
    agent_name: str = "operator"
    rationale: str = ""
    # Operator's sudo password from the UI popup. Used in-memory only (fed to
    # `sudo -S` over stdin), cached briefly, never persisted or logged.
    sudo_password: Optional[str] = None


class ExecuteApprovedRequest(BaseModel):
    engagement_id: str
    pending_id: int
    command: str
    agent_name: str = "operator"


def _get_scope(engagement_id: str) -> dict:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return json.loads(row["scope_json"])


@router.post("/run")
async def run_command(req: RunCommandRequest):
    """Stream a command through scope gate + approval gate."""
    scope = _get_scope(req.engagement_id)

    async def event_stream():
        parts: list[str] = []
        total = 0
        _CAP = 1_000_000    # bound the copy we keep for funnel folding; the port table is near the top
        async for chunk in get_execution_provider().stream_command(
            command=req.command,
            engagement_id=req.engagement_id,
            agent_name=_resolve_operator(req.agent_name),
            scope_json=scope,
            rationale=req.rationale or None,
            sudo_password=req.sudo_password,
            timeout=0,   # operator-interactive runs (chat / Commands / Active scan) never auto-kill
        ):
            if total < _CAP:
                parts.append(chunk)
                total += len(chunk)
            yield chunk

        # Fold a recognized terminal scan (nmap ports, nuclei/ffuf/feroxbuster/nikto findings) into
        # its matching Active-funnel host, so a scan run from the command terminal updates the host
        # row just like the per-host Scan panel does. Best-effort and never affects the command.
        try:
            from src.osint.active_funnel.scan_enrich import fold_terminal_scan
            note = await fold_terminal_scan(req.engagement_id, req.command, "".join(parts))
            if note:
                yield note
        except Exception:
            pass

    return StreamingResponse(event_stream(), media_type="text/plain")


@router.get("/sudo-status")
def sudo_status():
    """Whether a sudo password is currently cached, and seconds remaining."""
    return {"active": sudo_session.is_active(), "remaining": sudo_session.remaining()}


@router.post("/sudo-clear")
def sudo_clear():
    """Forget any cached sudo password immediately (operator 'lock')."""
    sudo_session.clear()
    return {"active": False, "remaining": 0}


@router.post("/execute-approved")
async def execute_approved(req: ExecuteApprovedRequest):
    """Stream execution of an already-approved command."""
    scope = _get_scope(req.engagement_id)

    async def event_stream():
        async for chunk in get_execution_provider().execute_approved(
            pending_id=req.pending_id,
            engagement_id=req.engagement_id,
            agent_name=_resolve_operator(req.agent_name),
            command=req.command,
            scope_json=scope,
        ):
            yield chunk

    return StreamingResponse(event_stream(), media_type="text/plain")


@router.get("/tools")
def list_tools():
    """Return the current tool registry."""
    tools = tool_registry.list_tools()
    errors = tool_registry.get_errors()
    return {
        "tools": [t.model_dump() for t in tools],
        "errors": errors,
    }


class HasBinariesRequest(BaseModel):
    binaries: list[str]


@router.post("/has-binaries")
def has_binaries(req: HasBinariesRequest):
    """Return which of the given binary names are on the system PATH.

    Frontend uses this to decide whether a :::cmd block is runnable here.
    PowerShell cmdlets (Verb-Noun) are routed through `pwsh` — so we map
    those to checking for `pwsh` itself.
    """
    import re
    ps_verb_noun = re.compile(r"^[A-Z][a-z]+-[A-Z][A-Za-z]+")
    out: dict[str, bool] = {}
    for name in req.binaries:
        name = (name or "").strip()
        if not name:
            continue
        probe = "pwsh" if ps_verb_noun.match(name) else name
        out[name] = shutil.which(probe) is not None
    return {"available": out}


@router.get("/scope-check")
def scope_check(engagement_id: str, command: str):
    """Dry-run scope gate check without executing."""
    from src.safeguards.scope_gate import check_scope, extract_targets
    scope = _get_scope(engagement_id)
    result = check_scope(command, scope)
    targets = extract_targets(command)
    return {
        "allowed": result.allowed,
        "reason": result.reason,
        "blocked_targets": result.blocked_targets,
        "detected_targets": targets,
    }
