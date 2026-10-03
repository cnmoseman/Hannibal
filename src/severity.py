"""One severity vocabulary for the whole app.

Before this, four+ places each had their own copy of the CVSS→band thresholds and the
Critical…Info ladder (report_full._cve_severity/_SEV_RANK, active_funnel.cve_enrich._severity_bucket,
dorks.normalize_severity, …). The unified findings store and both reports need ONE normalization
point so counts/rollups line up across sources. This is it — pure, no I/O.
"""
from __future__ import annotations

from typing import Iterable, Optional

# Most-severe → least. Index = rank (lower is worse); used for sorting and the exec posture band.
BANDS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_RANK = {b: i for i, b in enumerate(BANDS)}


def from_cvss(cvss) -> Optional[str]:
    """CVSS base score → band, matching NVD's thresholds (≥9 critical, ≥7 high, ≥4 medium,
    >0 low, else info). None when there is no parseable score."""
    try:
        v = float(cvss)
    except (TypeError, ValueError):
        return None
    if v >= 9.0:
        return "critical"
    if v >= 7.0:
        return "high"
    if v >= 4.0:
        return "medium"
    if v > 0.0:
        return "low"
    return "info"


def normalize(label=None, cvss=None) -> str:
    """Best band for a finding: prefer a source-provided severity name when it's one of the
    known bands, else derive from the CVSS score, else 'info'. Never raises."""
    s = str(label or "").strip().lower()
    if s in _RANK:
        return s
    return from_cvss(cvss) or "info"


def rank(band) -> int:
    """Sort key for a band (0 = critical … 4 = info; unknown sorts last)."""
    return _RANK.get(str(band or "").strip().lower(), len(BANDS))


def worst(bands: Iterable) -> Optional[str]:
    """The most-severe band in `bands`, or None when empty/all-unknown — the exec posture band."""
    known = [b for b in (str(x or "").strip().lower() for x in bands) if b in _RANK]
    return min(known, key=rank) if known else None


def counts(bands: Iterable) -> dict[str, int]:
    """Count-by-band over `bands`, always returning all five keys (0-filled) in severity order."""
    out = {b: 0 for b in BANDS}
    for b in (str(x or "").strip().lower() for x in bands):
        if b in out:
            out[b] += 1
    return out
