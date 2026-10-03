"""Shared constants and helpers for the OSINT API routes."""
import json

# SSE response headers shared by the streaming endpoints (initial-access + exec chat).
_SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}


def _sse(d: dict) -> str:
    """Format a dict as a Server-Sent Events `data:` frame."""
    return f"data: {json.dumps(d)}\n\n"
