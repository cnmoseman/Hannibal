"""Shared constants for the OSINT API routes."""

# SSE response headers shared by the streaming endpoints (initial-access + exec chat).
_SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
