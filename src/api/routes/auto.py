"""Autonomous-engagement endpoints.

For now: render the methodology playbook for the selected engagement type, filled
with the config from the Hannibal tab. This is the engagement guide; the agent
execution loop is a separate build.
"""
from __future__ import annotations

import json
import logging
import os
import re
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel

from src.autopilot.gate import authorize_phrase, build_preview
from src.autopilot.manager import manager
from src.database import get_conn

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auto", tags=["auto"])


def _load_scope(engagement_id: str) -> Optional[dict]:
    """Load an engagement's scope_json (parsed) or None if the engagement is missing."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
    if not row:
        return None
    sj = row["scope_json"]
    return json.loads(sj) if isinstance(sj, str) else sj

# Uploaded wordlists land here — same filesystem the executor/tools run on, so
# hydra/medusa/etc. can read the returned path directly.
WORDLIST_DIR = Path("./data/wordlists")
MAX_WORDLIST_BYTES = 64 * 1024 * 1024  # 64 MB


class Credential(BaseModel):
    username: str = ""
    password: str = ""


class PlanRequest(BaseModel):
    type: str
    name: str = ""
    objectives: str = ""
    in_scope: list[str] = []
    out_of_scope: list[str] = []
    login_url: Optional[str] = None
    ad_domain: Optional[str] = None
    ports: Optional[str] = None
    authenticated: bool = False
    credentials: list[Credential] = []
    username_wordlist: Optional[str] = None
    password_wordlist: Optional[str] = None
    bounds: dict = {}


class WordlistResponse(BaseModel):
    path: str
    name: str
    lines: int


@router.post("/wordlist", response_model=WordlistResponse)
async def upload_wordlist(file: UploadFile = File(...)) -> WordlistResponse:
    """Receive a .txt wordlist and store it where the tools can read it.

    Returns the absolute server path to hand straight to hydra/medusa/etc.
    """
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    if len(data) > MAX_WORDLIST_BYTES:
        raise HTTPException(status_code=413, detail="wordlist too large (max 64 MB)")

    safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(file.filename or "wordlist.txt"))
    if not safe.lower().endswith(".txt"):
        safe += ".txt"

    WORDLIST_DIR.mkdir(parents=True, exist_ok=True)
    dest = WORDLIST_DIR / f"{uuid.uuid4().hex[:8]}_{safe}"
    dest.write_bytes(data)

    lines = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    log.info("Stored wordlist %s (%d lines) at %s", safe, lines, dest)
    return WordlistResponse(path=str(dest.resolve()), name=safe, lines=lines)


# ─── Mandatory methodology review gate (AI draft → operator edit → AI review → approve) ──
from src import methodology as method


def _engagement_cfg_hash(engagement_id: str) -> str:
    """Hash of the engagement's persisted scope — what an approval is pinned to."""
    return method.config_hash(_load_scope(engagement_id) or {})


class MethodologyGenerateRequest(PlanRequest):
    engagement_id: str


class MethodologySubmitRequest(PlanRequest):
    engagement_id: str
    content: str


class MethodologyRecord(BaseModel):
    engagement_id: str
    content: str
    status: str
    review: dict = {}
    stale: bool = False


def _record(engagement_id: str) -> MethodologyRecord:
    rec = method.load(engagement_id)
    stale = method.is_stale(engagement_id, _engagement_cfg_hash(engagement_id))
    # 'none' (vs 'draft') tells the UI no methodology exists yet, so it shows the
    # generate intro rather than an empty DRAFT box.
    status = rec["status"] if rec["exists"] else "none"
    return MethodologyRecord(engagement_id=engagement_id, content=rec["content"],
                             status=status, review=rec["review"], stale=stale)


@router.post("/methodology/generate", response_model=MethodologyRecord)
def methodology_generate(req: MethodologyGenerateRequest) -> MethodologyRecord:
    """AI-draft the methodology from the engagement config, saved as an editable draft."""
    if _load_scope(req.engagement_id) is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    try:
        content = method.generate_methodology(req.model_dump())
    except Exception as exc:  # provider/runtime error → surface to the UI
        raise HTTPException(status_code=502, detail=f"methodology generation failed: {exc}")
    method.save_draft(req.engagement_id, content)
    return _record(req.engagement_id)


@router.get("/methodology/{engagement_id}", response_model=MethodologyRecord)
def methodology_get(engagement_id: str) -> MethodologyRecord:
    if _load_scope(engagement_id) is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    return _record(engagement_id)


@router.post("/methodology/{engagement_id}/submit", response_model=MethodologyRecord)
def methodology_submit(engagement_id: str, req: MethodologySubmitRequest) -> MethodologyRecord:
    """Save the operator's edited methodology and run the AI review gate over it."""
    if _load_scope(engagement_id) is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    method.save_draft(engagement_id, req.content)
    review = method.review_methodology(req.content, req.model_dump())
    method.set_review(engagement_id, review["approved"], review["issues"])
    return _record(engagement_id)


@router.post("/methodology/{engagement_id}/approve", response_model=MethodologyRecord)
def methodology_approve(engagement_id: str) -> MethodologyRecord:
    """Operator's explicit approval — only valid after the AI review passed."""
    if _load_scope(engagement_id) is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    rec = method.approve(engagement_id, _engagement_cfg_hash(engagement_id))
    if rec is None:
        raise HTTPException(status_code=409,
                            detail="methodology must pass AI review before it can be approved")
    return _record(engagement_id)


# ─── L3 autonomous run: pre-run authorization gate (ADR 0002 + 0006) ──────────
class PreviewRequest(BaseModel):
    engagement_id: str
    step_cap: int = 20
    time_cap_secs: float = 1800.0


class PreviewResponse(BaseModel):
    target: str
    in_scope: bool
    scope_reason: str
    engagement_type: str
    tier_ceiling: int
    stages: list[str]
    tools_to_run: list[str]
    step_cap: int
    time_cap_secs: float
    auth_phrase: str


@router.post("/run/preview", response_model=PreviewResponse)
def run_preview(req: PreviewRequest) -> PreviewResponse:
    """Resolve the pre-run summary the operator authorizes against (no run is started)."""
    scope = _load_scope(req.engagement_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    preview = build_preview(scope, step_cap=req.step_cap, time_cap_secs=req.time_cap_secs)
    return PreviewResponse(**asdict(preview))


class StartRequest(BaseModel):
    engagement_id: str
    authorization_phrase: str
    step_cap: int = 20
    time_cap_secs: float = 1800.0


class StartResponse(BaseModel):
    run_id: str
    status: str
    target: str


@router.post("/run/start", response_model=StartResponse)
def run_start(req: StartRequest) -> StartResponse:
    """Authorize and create an autonomous run. Out-of-scope is refused; the typed phrase
    must match the target host. The driving loop attaches over WebSocket (Slice 6)."""
    scope = _load_scope(req.engagement_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    preview = build_preview(scope, step_cap=req.step_cap, time_cap_secs=req.time_cap_secs)
    if not preview.in_scope:
        raise HTTPException(status_code=403, detail=f"target out of scope: {preview.scope_reason}")
    if not authorize_phrase(req.authorization_phrase):
        raise HTTPException(
            status_code=403,
            detail="authorization oath does not match",
        )
    # Mandatory methodology gate: the operator-approved methodology must exist AND
    # still match the current scope (a scope edit re-locks it). No approval → no run.
    if not method.is_approved(req.engagement_id, _engagement_cfg_hash(req.engagement_id)):
        if method.is_stale(req.engagement_id, _engagement_cfg_hash(req.engagement_id)):
            raise HTTPException(status_code=403,
                                detail="scope changed since approval — re-review and approve the methodology")
        raise HTTPException(status_code=403,
                            detail="methodology not approved — generate, review, and approve it before running")
    run_id, run = manager.start_run(
        req.engagement_id, scope,
        step_cap=req.step_cap, time_cap_secs=req.time_cap_secs,
    )
    log.info("Autopilot run %s started for engagement %s (target=%s)",
             run_id, req.engagement_id, preview.target)
    return StartResponse(run_id=run_id, status=run.status.value, target=preview.target)
