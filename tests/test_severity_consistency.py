"""Cross-surface severity consistency — the linter for the "same CVE, two numbers"
bug class.

The original defect showed one CVE (Zerologon, CVE-2020-1472) as CVSS 10.0 critical
in a table but 5.5 medium in a footnote. The root causes were (a) a CVSS-metric
selection bug (fixed in cve_lookup._preferred_metric, covered by test_cve_lookup)
and (b) several surfaces each owning a private copy of the CVSS->band ladder.

These tests assert that EVERY surface which maps a CVSS score to a severity band
agrees with the single source of truth, src.severity.from_cvss. If any surface
forks the ladder again, this fails — so the "two numbers on screen" class cannot
silently return.
"""
from src import severity
from src.osint.active_funnel.stages import _severity_bucket
from src.api.routes.report_full import _cve_severity

# Scores that straddle every NVD band edge (>=9 crit, >=7 high, >=4 med, >0 low, 0 info).
SCORES = [0.0, 0.1, 3.9, 4.0, 5.5, 6.9, 7.0, 8.9, 9.0, 9.8, 10.0]


def test_funnel_bucket_matches_canonical():
    for s in SCORES:
        assert _severity_bucket(s) == severity.from_cvss(s), f"funnel diverged at {s}"


def test_report_cve_severity_matches_canonical():
    # With no source-provided label, the report band must derive from the CVSS score
    # exactly as the canonical mapper does.
    for s in SCORES:
        assert _cve_severity(s, None) == severity.from_cvss(s), f"report diverged at {s}"


def test_report_prefers_a_valid_source_label_over_the_score():
    # A source-provided band name wins (normalize semantics); an unknown label falls
    # back to the score — same rule everywhere.
    assert _cve_severity(10.0, "low") == "low"
    assert _cve_severity(10.0, "not-a-band") == "critical"


def test_zerologon_is_critical_on_every_surface():
    # CVE-2020-1472 grounds to NVD base 10.0 -> critical everywhere; the stale
    # secondary 5.5 (medium) must never be what a surface shows.
    assert severity.from_cvss(10.0) == "critical"
    assert _severity_bucket(10.0) == "critical"
    assert _cve_severity(10.0, None) == "critical"
    assert severity.from_cvss(5.5) == "medium"   # 5.5 is genuinely medium — never critical's substitute


def test_band_ladder_is_the_shared_vocabulary():
    # The canonical band order is the one the rollups count against; keep it fixed so
    # counts/rollups line up across digest, findings tab, and report.
    assert severity.BANDS == ("critical", "high", "medium", "low", "info")
