"""CP degrade-stub for HC's ``src.osint.screenshots``.

``report_full`` imports this as ``screenshot_svc`` and uses three surfaces:
  * ``list_screenshots(eng_id)``  — top-level in ``_build_report_html``; [] here.
  * ``_url_from_name(name)``      — only inside the (empty) screenshots loop.
  * ``SHOT_ROOT``                 — only in ``build_report_bundle`` (the ZIP path),
    which CP routes never call. Keeping ``SHOT_ROOT / <eng_id>`` a NON-directory
    is what prevents that branch from ever reaching ``from src.safeguards import``.

The Command Post holds no screenshot artifacts in Tier-1, so listing is empty and
the Screenshots section drops.
"""
from __future__ import annotations

from pathlib import Path

# A deliberately non-existent root: SHOT_ROOT / <eng> is never a directory, so the
# zip-bundle screenshot branch (and its src.safeguards import) can't execute.
SHOT_ROOT = Path("data/screenshots")


def list_screenshots(engagement_id: str) -> list[dict]:
    """No screenshots on the Command Post (Tier-1). Returns []."""
    return []


def _url_from_name(name: str) -> str:
    """Best-effort URL slug for a screenshot filename. Unused on the empty CP path;
    defined for import fidelity. Returns '' (no URL known)."""
    return ""
