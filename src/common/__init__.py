"""Shared, dependency-light primitives reused across subsystems (funnel, autopilot, …)."""
from __future__ import annotations

import os
import re
from pathlib import Path

# Base directory (relative to the process working dir) that holds every engagement's
# on-disk data folder. Kept relative on purpose so it tracks wherever Hannibal is launched.
_ENGAGEMENTS_BASE = os.path.join("data", "engagements")


def engagement_data_dir(engagement_id: str) -> Path:
    """Resolve ./data/engagements/<engagement_id> and assert it stays inside the
    engagements base directory before any caller does mkdir/write/rmtree on it.

    Mirrors the containment used by src.safeguards.executor.engagement_output_dir:
    a slugified id (letters/digits/'.', '_', '-') resolves exactly as before, while a
    traversal payload ('..', a path separator, an absolute path, …) is rejected with
    ValueError so it can never escape the base. Empty / '.' / '..' ids also raise.
    """
    eid = (engagement_id or "").strip()
    # Valid slugified ids only ever contain [A-Za-z0-9._-]; a '/', '\\', or a bare
    # '.'/'..' segment only shows up in a traversal attempt.
    if eid in ("", ".", "..") or re.search(r"[^A-Za-z0-9._-]", eid):
        raise ValueError(f"unsafe engagement id: {engagement_id!r}")
    base = Path(_ENGAGEMENTS_BASE).resolve()
    candidate = (base / eid).resolve()
    if candidate != base and base not in candidate.parents:
        raise ValueError(f"engagement path escapes base: {engagement_id!r}")
    return candidate
