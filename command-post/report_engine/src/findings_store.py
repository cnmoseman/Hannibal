"""CP adapter-backed shim for HC's ``src.findings_store`` (report surface only).

The vendored builders + ``report_common.promoted_findings_enriched`` reach for
just two functions from this module:

  * ``list_findings(engagement_id, *, promoted_only=False, active_only=True)``
    → HC finding-row dicts. Backed by the CP store via ``report_engine.adapter``.
  * ``severity_rollup(findings)`` → ``{counts, worst, total}``.

Data comes from whatever CP store the active :func:`report_engine.adapter.bind`
put in scope (a ContextVar); with nothing bound this returns [] rather than
raising, so an import-time probe or a stray call degrades cleanly. Withdrawn
findings are excluded by default (the CP-specific hide, enforced in the adapter /
the store's list_findings chokepoint).

This is NOT HC's full findings_store — only the read surface the reports use.
"""
from __future__ import annotations

from report_engine import adapter


def list_findings(engagement_id: str, *, promoted_only: bool = False,
                  active_only: bool = True) -> list[dict]:
    """Promoted/active findings for a report, as HC finding-row dicts. Empty when
    no store is bound (so callers drop the section rather than 500)."""
    ctx = adapter.current()
    store = ctx.store if ctx is not None else None
    if store is None:
        return []
    return adapter.map_findings(store, engagement_id,
                                promoted_only=promoted_only, active_only=active_only)


def severity_rollup(findings: list[dict]) -> dict:
    """Count-by-band, worst band, total over a finding list (mirrors HC)."""
    return adapter.severity_rollup(findings)
