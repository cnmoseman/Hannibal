"""CP passthrough-shim for HC's ``src.findings_writeups``.

``report_common.promoted_findings_enriched`` does, inside ONE try/except::

    from src import findings_store, findings_writeups
    ...
    items = [findings_writeups.enrich(f) for f in items]

If this module were absent the whole promoted Findings section would silently
return [] (an empty deliverable). HC's real ``enrich`` fills gaps in a finding
from a writeup LIBRARY the Command Post does not carry; here it is a pure
passthrough, so the finding's OWN stored text always wins and nothing is lost.
"""
from __future__ import annotations


def enrich(finding: dict) -> dict:
    """Return the finding unchanged (no writeup library on the CP). The finding's
    own description/remediation/refs are already the authoritative text."""
    return dict(finding) if isinstance(finding, dict) else finding


def load() -> dict:
    """No writeup library on the CP."""
    return {}


def lookup(*args, **kwargs) -> dict:
    """No library entry to look up."""
    return {}
