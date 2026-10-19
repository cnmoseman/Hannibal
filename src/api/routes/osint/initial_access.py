"""OSINT API — initial-access ranking (live gowitness capture + zip import)."""
from __future__ import annotations

import asyncio
import json
import logging
import re

from fastapi import File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from src.api.routes.report_common import _now
from src.api.routes.report_full import _aggregate_findings
from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, get_conn
from src.osint import screenshots as screenshot_svc
from src.safeguards.redact import clean_error

from ._common import _SSE_HEADERS, _sse
from ._router import router

log = logging.getLogger(__name__)


class InitialAccessRequest(BaseModel):
    engagement_id: str


_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")   # keep raw IPs out of the subdomain list


async def _ia_rank_stream(engagement_id: str, agg: dict, intel: dict, apex: str):
    """Shared SSE tail for both initial-access entry points (live capture + zip import):
    analyzing phase → per-target progress → done/error, persisting the ranking."""
    yield _sse({"type": "phase", "phase": "analyzing", "captured": intel.get("count", 0)})
    from src.scoring.initial_access import rank_targets
    from src.scoring.persist import store_ranking
    q: asyncio.Queue = asyncio.Queue()
    sdir = screenshot_svc.SHOT_ROOT / engagement_id
    task = asyncio.create_task(rank_targets(
        agg, intel, apex, screenshot_dir=sdir,
        on_progress=lambda d, t, e: q.put_nowait({"type": "progress", "done": d, "total": t, "entry": e})))
    while not (task.done() and q.empty()):
        try:
            ev = await asyncio.wait_for(q.get(), timeout=0.3)
            yield _sse(ev)
        except asyncio.TimeoutError:
            continue
    try:
        result = task.result()
    except Exception as exc:
        log.warning("initial-access ranking failed for %s", engagement_id, exc_info=True)
        yield _sse({"type": "error", "error": clean_error(exc, 200)})
        return
    store_ranking(engagement_id, result)
    yield _sse({"type": "done", "result": result})


@router.post("/initial-access")
async def osint_initial_access(body: InitialAccessRequest):
    """Capture every resolving subdomain with gowitness, then have the LLM rank all
    resolving hosts by initial-access priority for a red-team operator. Streams
    progress as Server-Sent Events (capture phase → per-target analysis → done),
    and persists the ranking so it survives reload and renders in the report."""
    with get_conn() as conn:
        if not conn.execute("SELECT id FROM engagements WHERE id=?", (body.engagement_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = [dict(r) for r in conn.execute(
            # Exclude recon-only modes (attribution): ranking reads scan surface, never the recon
            # engine's phase rows (whose candidates are review-only and must not drive capture).
            f"SELECT * FROM osint_runs WHERE engagement_id=? AND status='complete'"
            f"{EXCLUDE_RECON_REPORT_MODES_SQL}",
            (body.engagement_id,)).fetchall()]
    if not runs:
        raise HTTPException(status_code=400, detail="Run a recon scan first")

    agg = _aggregate_findings(runs)
    apex = str(runs[-1].get("target") or "").split("//")[-1].split("/")[0].split(":")[0].strip().lower()
    resolving = sorted(h for h, e in (agg.get("subs") or {}).items() if e.get("ips"))
    urls: list[str] = []
    for h in resolving:
        urls += [f"https://{h}", f"http://{h}"]

    async def event_stream():
        yield _sse({"type": "phase", "phase": "capturing", "hosts": len(resolving)})
        intel = await screenshot_svc.capture_web_intel(body.engagement_id, urls)
        async for ev in _ia_rank_stream(body.engagement_id, agg, intel, apex):
            yield ev

    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS)


@router.post("/initial-access/import")
async def osint_initial_access_import(file: UploadFile = File(...), engagement_id: str = Form(...)):
    """Ingest an uploaded gowitness capture .zip (auto-detects SQLite/JSONL/CSV + PNGs)
    and rank its hosts exactly like the live button — merging with the engagement's recon
    if present — then persist. Streams SSE (extracting → per-target analysis → done)."""
    with get_conn() as conn:
        eng = conn.execute("SELECT scope_json FROM engagements WHERE id=?",
                           (engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        scope_json = eng["scope_json"]
        runs = [dict(r) for r in conn.execute(
            # Exclude recon-only modes (attribution): ranking reads scan surface, never the recon
            # engine's phase rows (whose candidates are review-only and must not drive capture).
            f"SELECT * FROM osint_runs WHERE engagement_id=? AND status='complete'"
            f"{EXCLUDE_RECON_REPORT_MODES_SQL}",
            (engagement_id,)).fetchall()]
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    if len(data) > 512 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="file too large (max 512 MB)")

    agg = _aggregate_findings(runs) if runs else {}
    apex = (str(runs[-1].get("target") or "").split("//")[-1].split("/")[0].split(":")[0].strip().lower()
            if runs else "")

    async def event_stream():
        yield _sse({"type": "phase", "phase": "extracting"})
        intel = await asyncio.get_running_loop().run_in_executor(
            None, screenshot_svc.ingest_gowitness_zip, engagement_id, data)
        # Fold any in-scope host the capture looked at (url + redirect final_url) into the
        # engagement's subdomain list if it isn't already known.
        added = _persist_gowitness_subs(engagement_id, intel, scope_json, apex,
                                        set((agg.get("subs") or {}).keys()))
        if added:
            yield _sse({"type": "phase", "phase": "subdomains_added",
                        "count": len(added), "hosts": added[:50]})
        async for ev in _ia_rank_stream(engagement_id, agg, intel, apex):
            yield ev

    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS)


def _persist_gowitness_subs(engagement_id: str, intel: dict, scope_json, apex: str,
                            existing: set[str]) -> list[str]:
    """Add in-scope hosts an uploaded gowitness capture looked at to the subdomain list.
    Returns the newly-added hosts. IPs and out-of-scope / already-known hosts are skipped;
    persisted as a `gowitness_subs` osint_run the aggregator treats as passive subdomains."""
    from src.osint.active_funnel.scope import ScopeGate

    gate = ScopeGate.from_engagement(scope_json, apex)
    new: list[str] = []
    seen = set(existing)
    for h in screenshot_svc.hosts_from_web_intel(intel):
        if h in seen or _IPV4_RE.match(h) or not gate.allows(h):
            continue          # skip dupes, bare IPs, and anything outside authorized scope
        seen.add(h)
        new.append(h)
    if not new:
        return []
    findings = json.dumps([{"check": "gowitness_subs", "data": {"subdomains": new}}])
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, started_at) "
            "VALUES (?, ?, 'passive', 'complete', ?, ?)",
            (engagement_id, apex or "gowitness-import", findings, _now()))
    return new


@router.get("/initial-access/{engagement_id}")
async def osint_initial_access_load(engagement_id: str):
    """The persisted initial-access ranking for an engagement (or an empty shell)."""
    from src.scoring.persist import load_ranking
    return load_ranking(engagement_id)
