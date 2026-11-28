"""Recon engine run endpoints (P2.3b).

`POST /api/recon/run/start` creates a recon run record + registers a process-local run, then
returns its id; the operator connects to the `/ws/recon` WebSocket with that id to drive it
(auto-within-scope runs straight through; approve-level runs step via operator-approved advance).

The funnel is per-engagement, so only ONE recon run may be active per engagement at a time — a
second start is refused (409) rather than racing two runs on the same persisted funnel.
"""
from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from src.autopilot.gate import AUTHORIZATION_PHRASE
from src.database import get_conn
from src.recon.manager import ReconRunActive, start_recon_run
from src.recon.runs import get_recon_runs

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/recon", tags=["recon"])


def _phrase_ok(typed: str) -> bool:
    """Match the typed oath against the authorization phrase, tolerant of case/whitespace —
    the same normalization the offensive Surus route used (src/api/routes/surus.py)."""
    norm = lambda s: " ".join((s or "").strip().split()).lower()
    return norm(typed) == norm(AUTHORIZATION_PHRASE)


def _target_in_scope(engagement_id: str, target: str) -> bool:
    """Whether `target` is inside the engagement's authorized scope. A separate, monkeypatchable
    helper (like `_engagement_exists`) so the route stays unit-testable offline."""
    from src.osint.active_funnel.scope import ScopeGate
    with get_conn() as conn:
        row = conn.execute(
            "SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
    if not row:
        return False
    return ScopeGate.from_engagement(row["scope_json"], target).allows(target)


class StartReconRequest(BaseModel):
    engagement_id: str
    target: str = ""
    autonomy: Optional[str] = None       # dial level; falls back to the configured default
    select_top_n: Optional[int] = None   # SELECT auto-promotion cap; falls back to the config
    passive_only: bool = False           # "autonomous passive" mode: passive FRONT phase only, no funnel
    authorization_phrase: str = ""       # the typed "Hannibal ad portas" oath — gates the WHOLE run


class StartReconResponse(BaseModel):
    run_id: str
    status: str
    autonomy: str


class ReconRunSummary(BaseModel):
    target: Optional[str] = None
    autonomy: Optional[str] = None
    status: Optional[str] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None


class ReconRunsResponse(BaseModel):
    runs: list[ReconRunSummary]
    count: int


class ReconPreviewStage(BaseModel):
    stage: str
    sends_traffic: bool
    note: str


class ReconPreview(BaseModel):
    target: str
    in_scope: bool                       # the same scope verdict the start route enforces
    autonomy: str
    select_top_n: int
    seeded_hosts: Optional[int] = None   # alive hosts already in the funnel; None = seeded at run time
    over_host_cap: bool
    stages: list[ReconPreviewStage]
    stealth_profile: str
    stealth: dict
    caps: dict                           # time_cap_secs / max_hosts / max_requests / max_consecutive_failures / max_api_calls
    cap_units: dict = {}                 # what each budget counts, in words


def _load_funnel(engagement_id: str):
    """The engagement's persisted funnel (read-only). Separate + monkeypatchable, like the helpers
    above."""
    from src.osint.active_funnel.store import load_funnel
    return load_funnel(engagement_id)


def _engagement_exists(engagement_id: str) -> bool:
    with get_conn() as conn:
        return conn.execute(
            "SELECT 1 FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone() is not None


@router.post("/run/start", response_model=StartReconResponse)
def run_start(req: StartReconRequest) -> StartReconResponse:
    """Create and register a recon run for the engagement, returning its id. 404 if the engagement
    is unknown, 409 if a recon run is already active for it (one per engagement — shared funnel).
    `autonomy`/`select_top_n` default to the engagement's configured recon dial when omitted; the
    manager normalizes the dial and clamps the cap."""
    target = req.target.strip()
    if not target:
        # The passive-seed FRONT phase runs OSINT against this target; an empty one would sweep
        # garbage. Validate at the boundary (CLAUDE.md) rather than seed from "". Use the trimmed
        # value from here on so a padded target isn't persisted/displayed verbatim (the run record
        # and the mode='passive'/'attribution' osint_runs rows store it).
        raise HTTPException(status_code=400, detail="target is required")
    if not _engagement_exists(req.engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    # The typed oath gates the WHOLE run (passive included) as a deliberate-intent signal, and is
    # enforced HERE — not just in the UI — so a direct/scripted/replayed call can't start a run
    # without it (the offensive Surus route gated server-side too; this restores that). Independent
    # of the scope gate: the oath is "I mean to", scope is "which target".
    if not _phrase_ok(req.authorization_phrase):
        raise HTTPException(
            status_code=403,
            detail=f"authorization oath required. Type '{AUTHORIZATION_PHRASE}' to launch")
    # An ACTIVE run sends packets to the target's resolved hosts, so the apex must be in the
    # engagement's authorized scope. A PASSIVE run sends NO target traffic (ADR R2), so it is
    # exempt from the scope gate — only the oath gates it.
    if not req.passive_only and not _target_in_scope(req.engagement_id, target):
        raise HTTPException(status_code=403, detail=f"target '{target}' is out of scope")

    from src.config import get_config
    rc = get_config().recon
    autonomy = req.autonomy if req.autonomy is not None else rc.autonomy
    top_n = req.select_top_n if req.select_top_n is not None else rc.select_top_n

    # start_recon_run enforces one-active-run-per-engagement ATOMICALLY (check + register under one
    # lock), so the 409 guard can't be lost to a check-then-act race between two concurrent starts.
    try:
        run = start_recon_run(req.engagement_id, target=target,
                              autonomy=autonomy, select_top_n=top_n,
                              passive_only=req.passive_only)
    except ReconRunActive as exc:
        # Name the active run so the operator can recover (connect /ws/recon and halt it, or resume
        # it) instead of being wedged — a disconnected run stays registered and resumable.
        raise HTTPException(
            status_code=409,
            detail=f"a recon run ({exc.run_id}) is already active for this engagement; "
                   f"resume it or halt it over /ws/recon to start a new one")
    log.info("Recon run %s started for engagement %s (autonomy=%s)",
             run.run_id, req.engagement_id, run.level.value)
    return StartReconResponse(run_id=run.run_id, status=run.status, autonomy=run.level.value)


@router.get("/runs/{engagement_id}", response_model=ReconRunsResponse)
def list_recon_runs(engagement_id: str) -> ReconRunsResponse:
    """The engagement's recon runs (newest first), trimmed to display fields. Gates the Recon Report
    action in the UI (the report 404s when no recon run exists) and lists what has run so far. 404 if
    the engagement is unknown, so the UI can tell 'no such engagement' apart from 'no runs yet'."""
    if not _engagement_exists(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    runs = get_recon_runs(engagement_id)   # kind='recon' only; newest-first
    summaries = [ReconRunSummary(target=r.get("target"), autonomy=r.get("autonomy"),
                                 status=r.get("status"), started_at=r.get("started_at"),
                                 finished_at=r.get("finished_at")) for r in runs]
    return ReconRunsResponse(runs=summaries, count=len(summaries))


@router.get("/preview", response_model=ReconPreview)
def run_preview(engagement_id: str = Query(...), target: str = Query("")) -> ReconPreview:
    """Scope / footprint preview for an ACTIVE run, shown before the oath (PRD "Control / stop").
    READ-ONLY: it reads the engagement scope, the persisted funnel and the recon config — it does
    not start or register a run and sends nothing to any target. It reports the same scope verdict
    the start route enforces (an out-of-scope target previews as `in_scope: false`; the start route
    still refuses it), the hosts already in the funnel, the stages that send traffic, the stealth
    profile in effect and the run caps. 400 without a target, 404 for an unknown engagement."""
    target = target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="target is required")
    if not _engagement_exists(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")

    from src.config import get_config
    from src.recon.caps import RunCaps
    from src.recon.preview import build_preview
    rc = get_config().recon
    return ReconPreview(**build_preview(
        target=target,
        in_scope=_target_in_scope(engagement_id, target),
        funnel=_load_funnel(engagement_id),
        autonomy=rc.autonomy,
        select_top_n=rc.select_top_n,
        caps=RunCaps.from_config(rc),
    ))
