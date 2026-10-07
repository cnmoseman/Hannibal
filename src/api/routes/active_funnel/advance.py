"""Active-funnel stage advance — the quiet-stage SSE runner, the dangling-CNAME
subdomain-takeover sweep, and the Shodan enrichment stream."""
from __future__ import annotations

import json
import logging

from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from src.database import get_conn
from src.osint.audit_exec import audit_context
from src.osint.active_funnel import Stage, get_profile
from src.osint.active_funnel.governor import StealthGovernor
from src.osint.active_funnel.store import load_funnel, save_funnel
from src.osint.active_funnel.stages import (
    run_fingerprint, run_liveness, run_resolve, run_select, run_shodan,
    run_takeover, run_visual,
)

from ._router import router
from ._common import _QUIET, _require_engagement, _state_dict, AdvanceRequest, EnrichScopeRequest

log = logging.getLogger(__name__)

async def _advance_takeover(engagement_id: str, body: AdvanceRequest):
    """Run the dangling-CNAME subdomain-takeover sweep over the alive cohort (or a hand-picked
    `only` subset), streaming a per-node verdict then a final state event. Mirrors the quiet
    advance SSE pattern; writes node.data['takeover'] and persists on completion/halt."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    governor = StealthGovernor(get_profile(funnel.stealth_profile))
    only = [h for h in (body.only or []) if h] or None

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'takeover'})}\n\n"
        errored = False
        try:
          with audit_context(engagement_id, "active-funnel"):
            async for ev in run_takeover(funnel, governor=governor, rerun=body.rerun, only=only):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:
            errored = True
            log.warning("active-funnel takeover failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            funnel.total_requests += governor.sent
            funnel.total_blocks += governor.blocks
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
        if not errored:                                # a failed run already told the client — no 'done'
            done = {"type": "done", "stage": "takeover",
                    "sent": governor.sent, "blocks": governor.blocks, **_state_dict(funnel)}
            yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/advance")
async def advance_stage(engagement_id: str, body: AdvanceRequest):
    """Run one quiet stage over its ready nodes, streaming a per-node event as each
    resolves, then a final state event. Persists the funnel when the stage completes."""
    # The dangling-CNAME takeover sweep is a quiet post-resolve enrichment, not a pipeline
    # Stage enum member — run it through its own branch so the operator can trigger it too.
    if body.stage == "takeover":
        return await _advance_takeover(engagement_id, body)
    try:
        stage = Stage(body.stage)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"unknown stage: {body.stage}")
    # The funnel is all quiet stages now — loud scanning moved to the per-host Scan panel.
    if stage not in _QUIET:
        raise HTTPException(status_code=400, detail=f"stage '{stage.value}' can't be advanced")

    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    governor = StealthGovernor(get_profile(funnel.stealth_profile))

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': stage.value})}\n\n"
        try:
          with audit_context(engagement_id, "active-funnel"):
            rerun = body.rerun
            # A non-empty `only` scopes the stage to a hand-picked subset (the "Run step on N
            # selected" toolbar action); the runner reinstates any dropped-at-this-stage pick and
            # decides advance/eliminate per host, so a mixed selection is handled in one pass.
            only = [h for h in (body.only or []) if h] or None
            if stage == Stage.RESOLVE:
                gen = run_resolve(funnel, governor=governor, rerun=rerun, only=only)
            elif stage == Stage.LIVENESS:
                gen = run_liveness(funnel, governor=governor, rerun=rerun, only=only)
            elif stage == Stage.FINGERPRINT:
                gen = run_fingerprint(funnel, governor=governor, rerun=rerun, only=only)
            elif stage == Stage.SELECT:
                gen = run_select(funnel, rerun=rerun, only=only)
            else:
                gen = run_visual(funnel, engagement_id, rerun=rerun, only=only)
            async for ev in gen:
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            log.warning("active-funnel advance failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            # Persist progress even when the operator HALTS mid-scan (client abort → the stream
            # is cancelled and this finally still runs), so hosts already probed aren't lost.
            funnel.total_requests += governor.sent     # accumulate the footprint meter
            funnel.total_blocks += governor.blocks
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
            # A completed (or halted) stage changed node data — refresh the intel index so chat
            # memory can retrieve the new ports/tech/status. Best-effort; debounced + delta, so
            # frequent advances coalesce and only changed nodes re-embed (ADR 0007/0009).
            try:
                from src.rag.store import schedule_reindex
                schedule_reindex(engagement_id)
            except Exception:  # pragma: no cover - reindex is advisory
                log.debug("intel reindex trigger failed after funnel advance", exc_info=True)
        done = {"type": "done", "stage": stage.value,
                "sent": governor.sent, "blocks": governor.blocks, **_state_dict(funnel)}
        yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/shodan")
async def enrich_shodan(engagement_id: str, body: EnrichScopeRequest | None = None):
    """Two-tier Shodan enrichment: the free keyless InternetDB (ports / CVEs / CPEs / tags) for
    breadth, plus the keyed /shodan/host lookup (services, versions, HTTP components, TLS/JARM,
    CVSS) for depth when a key is configured. PASSIVE — queries Shodan by IP, never the target.
    Works with no API key (InternetDB only). Scope: `only` runs on just those hosts; omitted =
    the current-phase cohort. Streams a per-node event then a final state event."""
    from src.config import get_config
    from src.osint.passive import _api_key
    cfg = get_config().osint
    has_key = bool(_api_key("shodan_api_key", cfg.shodan_api_key_env))
    only = [h for h in ((body.only if body else None) or []) if h] or None
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'shodan', 'keyed': has_key})}\n\n"
        try:
          with audit_context(engagement_id, "active-funnel"):
            async for ev in run_shodan(funnel, keyed=has_key, only=only):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            log.warning("active-funnel shodan failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        with get_conn() as conn:
            save_funnel(funnel, conn=conn)
        done = {"type": "done", "stage": "shodan", **_state_dict(funnel)}
        yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


