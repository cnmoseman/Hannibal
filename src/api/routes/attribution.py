"""Owner attribution + verification API.

`POST /api/attribution` streams discovery+verification (owner name / seed domains →
candidate owned-domains, each with a verdict + evidence). `POST /api/attribution/verify`
is the standalone 'is this one domain theirs?' check. See docs/prd/attribution-engine.md.

Output is candidates for REVIEW — this never writes engagement scope.
"""
from __future__ import annotations

import json
import logging

from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from src.osint import attribution
from src.osint.audit_exec import audit_context

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/attribution", tags=["attribution"])


class AttributeRequest(BaseModel):
    owner: str = ""              # company name (optional)
    seeds: list[str] = []        # known seed domain(s)
    engagement_id: str = ""      # for the audit trail (optional)
    ai: bool = False             # run the agentic web judge as the PRIMARY verdict
    active_favicon: bool = False # opt-in: also run the ACTIVE favicon-hash discovery feeder
    ptr_sweep: bool = False      # PTR-sweep strong-match ASNs for extra candidates


class VerifyRequest(BaseModel):
    domain: str
    owner: str = ""
    owned_domains: list[str] = []
    engagement_id: str = ""
    ai: bool = False             # run the agentic web judge as the PRIMARY verdict


class VerifyBatchRequest(BaseModel):
    candidates: list[str] = []   # the list to verify (pasted or read from an uploaded .txt)
    owner: str = ""
    owned_domains: list[str] = []  # seed domains that define the target identity
    engagement_id: str = ""
    ai: bool = False


@router.post("")
async def run_attribution(req: AttributeRequest):
    """Discover + verify candidate owned-domains. Streams SSE events:
    {type: info|candidate|ranking}. Never modifies scope."""
    owner = req.owner.strip() or None
    seeds = [s.strip() for s in req.seeds if s.strip()]

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'owner': owner, 'seeds': seeds})}\n\n"
        try:
            with audit_context(req.engagement_id or "attribution", "attribution"):
                async for ev in attribution.attribute(owner_name=owner, seeds=seeds, ai=req.ai,
                                                       active_favicon=req.active_favicon,
                                                       ptr_sweep=req.ptr_sweep):
                    yield f"data: {json.dumps(ev)}\n\n"
        except Exception as exc:                       # never break the stream mid-flight
            log.warning("attribution stream failed: %s", exc)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/verify")
async def verify_one(req: VerifyRequest):
    """Standalone verification of a single domain against a company identity."""
    owned = [d.strip() for d in req.owned_domains if d.strip()]
    with audit_context(req.engagement_id or "attribution", "attribution"):
        cand = await attribution.verify_domain(req.domain.strip(), req.owner.strip(), owned, ai=req.ai)
    return cand.as_dict()


@router.post("/verify-batch")
async def verify_batch(req: VerifyBatchRequest):
    """Verify a LIST of candidate domains (pasted or from an uploaded .txt) against the target
    identity. Streams SSE events {type: info|candidate|ranking}. Never modifies scope."""
    candidates = [c.strip() for c in req.candidates if c.strip()]
    owner = req.owner.strip() or None
    owned = [d.strip() for d in req.owned_domains if d.strip()]

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'count': len(candidates)})}\n\n"
        try:
            with audit_context(req.engagement_id or "attribution", "attribution"):
                async for ev in attribution.verify_many(candidates, owner_name=owner,
                                                         seeds=owned, ai=req.ai):
                    yield f"data: {json.dumps(ev)}\n\n"
        except Exception as exc:
            log.warning("attribution verify-batch failed: %s", exc)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
