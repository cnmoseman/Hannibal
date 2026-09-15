"""CP passthrough-shim for HC's ``src.osint.dorks`` normalisation helpers.

``exec_report`` imports ``normalize_category`` and ``normalize_severity`` at
module load and applies them when rendering dork findings. HC's real module coerces
AI-supplied values into a fixed allowed set; the Command Post has no dork taxonomy
config, so these mirror HC's *behaviour* with a self-contained allow-list: a value
already shaped like a band/category passes through, otherwise it degrades to a
benign default. No I/O, no config dependency.
"""
from __future__ import annotations

# Mirrors HC severity.BANDS (the only severities the exec report colours).
_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def normalize_category(value, title: str = "", link: str = "") -> str:
    """Coerce a category to a slug (lower_snake). Unknown/empty → '' so the exec
    report falls back to its generic bucket. Passthrough, never raises."""
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def normalize_severity(value) -> str:
    """Coerce a severity into the known band set; default 'info' (mirrors HC)."""
    v = str(value or "").strip().lower()
    return v if v in _SEVERITIES else "info"
