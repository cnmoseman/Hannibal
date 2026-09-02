"""Single source of truth for secret masking.

Both the webscan secret scanner and the gitleaks parser mask credentials before they
enter a stored/synced finding. Keeping the masking here — a dependency-light module with
no http/network imports — lets the gitleaks parser reuse it without pulling in the
webscan/http stack, so the redaction contract can never drift between the two.
"""
from __future__ import annotations

from typing import Optional


def redact(secret: Optional[str]) -> str:
    """Mask a matched secret so it stays identifiable but is never disclosed.

    A short value (<= 10 chars) shows only its first and last character; a longer one
    shows a 4-char head, a 3-char tail, and its length — never the middle. Empty/None
    collapse to a bare ellipsis."""
    s = (secret or "").strip()
    if not s:
        return "…"
    if len(s) <= 10:
        return (s[0] + "…" + s[-1]) if len(s) > 2 else "…"
    return f"{s[:4]}…{s[-3:]} ({len(s)} chars)"
