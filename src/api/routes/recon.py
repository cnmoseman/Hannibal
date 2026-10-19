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

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from src.database import get_conn
from src.recon.manager import ReconRunActive, start_recon_run
from src.recon.runs import get_recon_runs

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/recon", tags=["recon"])


class StartReconRequest(BaseModel):
    engagement_id: str
    target: str = ""
    autonomy: Optional[str] = None       # dial level; falls back to the configured default
    select_top_n: Optional[int] = None   # SELECT auto-promotion cap; falls back to the config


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
    if not req.target.strip():
        # The passive-seed FRONT phase runs OSINT against this target; an empty one would sweep
        # garbage. Validate at the boundary (CLAUDE.md) rather than seed from "".
        raise HTTPException(status_code=400, detail="target is required")
    if not _engagement_exists(req.engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")

    from src.config import get_config
    rc = get_config().recon
    autonomy = req.autonomy if req.autonomy is not None else rc.autonomy
    top_n = req.select_top_n if req.select_top_n is not None else rc.select_top_n

    # start_recon_run enforces one-active-run-per-engagement ATOMICALLY (check + register under one
    # lock), so the 409 guard can't be lost to a check-then-act race between two concurrent starts.
    try:
        run = start_recon_run(req.engagement_id, target=req.target,
                              autonomy=autonomy, select_top_n=top_n)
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
