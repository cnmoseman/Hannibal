"""Scheduled re-scan control surface (continuous monitoring, W6).

GET/PUT /api/schedule/{engagement_id} — read / configure the per-engagement rescan schedule
(default-disabled). POST /api/schedule/{engagement_id}/run — trigger a rescan now. GET
/api/schedule/{engagement_id}/runs — the rescan history.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from src import scheduler
from src.database import get_conn

router = APIRouter(prefix="/api/schedule", tags=["schedule"])


class ScheduleRequest(BaseModel):
    enabled: bool | None = None
    cadence_secs: int | None = None
    stages: list[str] | None = None


def _require_engagement(engagement_id: str) -> None:
    with get_conn() as c:
        row = c.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="engagement not found")


@router.get("/{engagement_id}")
async def get_schedule(engagement_id: str):
    """The engagement's rescan schedule (default-disabled when none is configured)."""
    _require_engagement(engagement_id)
    return scheduler.get_schedule(engagement_id)


@router.put("/{engagement_id}")
async def put_schedule(engagement_id: str, body: ScheduleRequest):
    """Configure the rescan schedule: enable/disable, cadence, and which stages to re-run.
    A schedule is DEFAULT-DISABLED — this is the only way to turn one on."""
    _require_engagement(engagement_id)
    if body.cadence_secs is not None and body.cadence_secs < 60:
        raise HTTPException(status_code=400, detail="cadence_secs must be at least 60")
    return scheduler.set_schedule(engagement_id, enabled=body.enabled,
                                  cadence_secs=body.cadence_secs, stages=body.stages)


@router.post("/{engagement_id}/run")
async def run_now(engagement_id: str):
    """Trigger a rescan immediately (operator-initiated). Returns the run outcome."""
    _require_engagement(engagement_id)
    result = await scheduler.run_engagement_rescan(engagement_id, trigger="manual")
    return result


@router.get("/{engagement_id}/runs")
async def get_runs(engagement_id: str, limit: int = 50):
    """The engagement's rescan history, newest first."""
    _require_engagement(engagement_id)
    return {"runs": scheduler.list_runs(engagement_id, limit=limit)}
