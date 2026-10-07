"""Active-funnel CVE + AI enrichment — local CVE-DB build/status, CVE-severity grade,
version→CVE correlation, and AI site-type classification."""
from __future__ import annotations

import json
import logging

from fastapi import HTTPException
from fastapi.responses import StreamingResponse

from src.database import get_conn
from src.osint.audit_exec import audit_context
from src.osint.active_funnel.store import load_funnel, save_funnel
from src.osint.active_funnel.stages import enrich_cve_severity, enrich_version_cves
from src.osint.active_funnel.typer import classify_types

from ._router import router
from ._common import _require_engagement, _state_dict, EnrichScopeRequest

log = logging.getLogger(__name__)

@router.get("/cve-db/status")
async def cve_db_status_route():
    """Is the local CVE grading mirror built, how many CVEs, and when refreshed?"""
    from src.osint import cve_db
    return cve_db.status()


@router.post("/cve-db/build")
async def cve_db_build_route(incremental: bool = False):
    """Build/refresh the local CVE grading mirror from the fkie-cad GitHub feeds (works where
    NVD's own endpoint doesn't). `incremental=true` pulls only the last-8-days delta. Streams a
    per-feed progress event then a final status event. One-time-ish; grading itself is offline."""
    from src.osint import cve_db

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'cve-db', 'incremental': incremental})}\n\n"
        try:
            async for ev in cve_db.build_or_update(incremental=incremental):
                yield f"data: {json.dumps({'type': 'progress', **ev})}\n\n"
        except Exception as exc:
            log.warning("cve-db build failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        yield f"data: {json.dumps({'type': 'done', **cve_db.status()})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/cve-severity")
async def enrich_cve_severity_route(engagement_id: str, body: EnrichScopeRequest | None = None):
    """Grade every CVE the funnel has surfaced with base score + exploit category + CISA-KEV
    (so the report can colour-code them), stored per-node under shodan['cve_meta']. OFFLINE —
    reads the local CVE mirror (build it via /cve-db/build), plus any CVSS the keyed Shodan tier
    already collected. Instant + deterministic. Scope: `only` grades just those hosts' CVEs;
    omitted = every alive host carrying CVEs. Streams a per-CVE event then a final state event."""
    only = [h for h in ((body.only if body else None) or []) if h] or None
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'cve'})}\n\n"
        errored = False
        try:
          with audit_context(engagement_id, "active-funnel"):
            # lazy=True lets misses on the local NVD mirror fall back to a per-CVE
            # GitHub fetch (fkie-cad, IPv4 via curl -4 — the box has no IPv6), so
            # the funnel grades every CVE even before the full mirror is built.
            # 404s are negatively cached; the enricher stays offline + deterministic.
            async for ev in enrich_cve_severity(funnel, lazy=True, only=only):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            errored = True
            log.warning("active-funnel cve-severity failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            # Persist partial work on ANY exit — including a client disconnect / cancellation
            # mid-pass (CancelledError bypasses the except), so folded grades aren't lost.
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
        if not errored:                                # a failed run already told the client — no 'done'
            done = {"type": "done", "stage": "cve", **_state_dict(funnel)}
            yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/version-cves")
async def enrich_version_cves_route(engagement_id: str, body: EnrichScopeRequest | None = None):
    """Correlate each host's FINGERPRINTED product versions (Server/X-Powered-By banners, nmap
    service versions, Shodan CPEs — all already gathered) to real CVEs via the CVE source
    (NVD → Shodan CVEDB → offline searchsploit) and fold them into shodan.vulns/cvss/cve_meta,
    so the row chips + the CVE-severity grader + the reports all pick them up. Unlike the Shodan
    tier this covers every fingerprinted host, not just Shodan-indexed IPs. Scope: `only` limits
    to those hosts; omitted = the whole alive cohort. Streams a per-host event then a state event.
    Audited (the tool queries land in the engagement's audit trail via audit_context)."""
    only = [h for h in ((body.only if body else None) or []) if h] or None
    # Default to the full enabled multi-source registry; an operator can pin a single provider.
    source = (body.source if body else None) or "auto"
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'version_cve'})}\n\n"
        errored = False
        try:
          with audit_context(engagement_id, "active-funnel"):
            async for ev in enrich_version_cves(funnel, only=only, source=source):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            errored = True
            log.warning("active-funnel version-cves failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            # Persist partial work on ANY exit — including a client disconnect / cancellation
            # mid-pass (CancelledError bypasses the except), so folded CVEs aren't lost.
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
        if not errored:                                # a failed run already told the client — no 'done'
            done = {"type": "done", "stage": "version_cve", **_state_dict(funnel)}
            yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/classify-types")
async def classify_types_route(engagement_id: str, body: EnrichScopeRequest | None = None):
    """AI auto-classify site types in one LLM pass (text signals: hostname / title / server /
    tech / login hint). Confident labels auto-apply and re-score; the operator's manual type
    always wins. Scope: `only` classifies just those hosts; omitted = the whole alive cohort.
    Returns a summary + fresh state."""
    only = [h for h in ((body.only if body else None) or []) if h] or None
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    try:
        with audit_context(engagement_id, "active-funnel"):
            summary = await classify_types(funnel, only=only)
    except Exception as exc:
        from src.safeguards.redact import redact_command
        log.exception("classify-types failed for engagement %s", engagement_id)
        raise HTTPException(status_code=500,
                            detail=f"classify failed: {type(exc).__name__}: {redact_command(str(exc))[:200]}")
    if summary.get("error"):
        raise HTTPException(status_code=502, detail=f"AI classify failed: {summary['error']}")
    with get_conn() as conn:
        save_funnel(funnel, conn=conn)
    return {**summary, **_state_dict(funnel)}


