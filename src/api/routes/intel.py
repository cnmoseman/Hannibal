"""Engagement Intel RAG — manual reindex + status endpoints.

The index normally refreshes itself in the background on scan-finish and parse events
(src/rag/store.schedule_reindex). These endpoints are the manual backstop: force a full
rebuild, or check how many chunks are currently indexed. Sync `def` handlers so FastAPI
runs them in a worker thread — embedding is CPU-bound and must not block the event loop.
"""
from __future__ import annotations

import logging
import threading

from fastapi import APIRouter, HTTPException

from src.database import get_conn

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/intel", tags=["intel"])

# Single-flight guard: a full rebuild is expensive, so a duplicate reindex of the SAME
# engagement (double-click, retry, overlapping callers) returns 409 rather than launching a
# second redundant embed pass. Different engagements still reindex concurrently.
_reindex_guard = threading.Lock()
_reindex_active: set[str] = set()


def _require_engagement(engagement_id: str) -> None:
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")


@router.post("/reindex/{engagement_id}")
def reindex(engagement_id: str):
    """Force a full rebuild of the engagement's intel index. Blocks (in a worker
    thread) until embedding completes; returns the number of chunks indexed."""
    _require_engagement(engagement_id)
    with _reindex_guard:
        if engagement_id in _reindex_active:
            raise HTTPException(status_code=409, detail="A reindex is already running for this engagement")
        _reindex_active.add(engagement_id)
    try:
        from src.rag.store import index_engagement
        n = index_engagement(engagement_id)
    except RuntimeError as exc:   # e.g. fastembed not installed
        raise HTTPException(status_code=503, detail=str(exc))
    finally:
        with _reindex_guard:
            _reindex_active.discard(engagement_id)
    return {"engagement_id": engagement_id, "indexed": n}


@router.get("/status/{engagement_id}")
def status(engagement_id: str):
    """How many intel chunks are currently indexed for the engagement."""
    _require_engagement(engagement_id)
    from src.rag.store import index_size
    return {"engagement_id": engagement_id, "indexed": index_size(engagement_id)}
