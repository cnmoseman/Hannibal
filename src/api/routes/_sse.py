"""Shared Server-Sent Events helpers for the streaming API routes.

Every SSE endpoint frames its events the same way and sends the same anti-buffering
headers; keep that contract in one place so a change to the wire format is one edit."""
import json

# SSE response headers shared by every streaming endpoint.
_SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}


def _sse(d: dict) -> str:
    """Format a dict as a Server-Sent Events `data:` frame."""
    return f"data: {json.dumps(d)}\n\n"
