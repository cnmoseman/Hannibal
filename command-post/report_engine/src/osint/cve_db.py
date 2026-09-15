"""CP degrade-stub for HC's ``src.osint.cve_db``.

``report_full`` (try-wrapped) calls ``cve_db.grade(cid)`` to backfill EPSS/CVSS on
CVE rows. The Command Post ships no local CVE grading DB in Tier-1, so ``grade``
returns None and the builder keeps whatever the finding already carries.
"""
from __future__ import annotations


def grade(cve_id: str, path=None):
    """No CVE enrichment DB on the CP → None (builder uses the finding's own data)."""
    return None
