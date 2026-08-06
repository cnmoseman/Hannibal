"""The one severity vocabulary — CVSS→band, label normalization, worst/counts."""
from __future__ import annotations

from src import severity


def test_from_cvss_thresholds():
    assert severity.from_cvss(9.8) == "critical"
    assert severity.from_cvss(9.0) == "critical"
    assert severity.from_cvss(7.5) == "high"
    assert severity.from_cvss(4.0) == "medium"
    assert severity.from_cvss(3.9) == "low"
    assert severity.from_cvss(0.1) == "low"
    assert severity.from_cvss(0.0) == "info"
    assert severity.from_cvss(None) is None          # no score → no band
    assert severity.from_cvss("nan-ish") is None


def test_normalize_prefers_label_then_cvss_then_info():
    assert severity.normalize("High") == "high"        # valid label wins (case-insensitive)
    assert severity.normalize("bogus", 9.5) == "critical"   # bad label → derive from score
    assert severity.normalize(None, 5.0) == "medium"
    assert severity.normalize(None, None) == "info"    # nothing → info floor


def test_rank_orders_bands_and_unknown_last():
    assert severity.rank("critical") == 0 and severity.rank("info") == 4
    assert severity.rank("nonsense") == len(severity.BANDS)   # unknown sorts last
    assert sorted(["low", "critical", "medium"], key=severity.rank) == ["critical", "medium", "low"]


def test_worst_and_counts():
    assert severity.worst(["low", "high", "medium"]) == "high"
    assert severity.worst([]) is None and severity.worst(["junk"]) is None
    c = severity.counts(["high", "high", "low", "junk"])
    assert c == {"critical": 0, "high": 2, "medium": 0, "low": 1, "info": 0}


def test_delegating_call_sites_match():
    # The old copies delegate here now — same results.
    from src.osint.active_funnel.stages import _severity_bucket
    from src.api.routes.report_full import _cve_severity
    assert _severity_bucket(9.9) == "critical" and _severity_bucket(None) is None
    assert _cve_severity(None, "Medium") == "medium" and _cve_severity(8.0, None) == "high"
