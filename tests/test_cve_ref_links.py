"""Per-CVE research link-chips in the OSINT report — an operator pivots from a correlated
CVE to NVD/KEV/EPSS/Exploit-DB/GitHub in one click. Curated URL set adapted from
leebaird/discover's cve.sh (which opens the same sources as browser tabs)."""
from __future__ import annotations

from src.api.routes.report_full import _cve_ref_links, _cve_id_link


def test_ref_links_render_all_curated_sources():
    html = _cve_ref_links("CVE-2021-44228")
    assert html.count("<a ") == 5
    for label in ("NVD", "KEV", "EPSS", "Exploit-DB", "GitHub"):
        assert f">{label}</a>" in html
    # id is folded into every href, upper-cased and unescaped (regex-gated as URL-safe).
    assert "nvd.nist.gov/vuln/detail/CVE-2021-44228" in html
    assert "first.org/epss/?cve=CVE-2021-44228" in html


def test_ref_links_normalize_case():
    assert "CVE-2021-44228" in _cve_ref_links("cve-2021-44228")


def test_ref_links_empty_for_malformed_id():
    assert _cve_ref_links("not-a-cve") == ""
    assert _cve_ref_links("") == ""
    # No CVE-shaped injection vector survives the regex gate.
    assert _cve_ref_links("CVE-2021-4<script>") == ""


def test_cve_id_link_links_valid_and_passes_through_malformed():
    assert "nvd.nist.gov" in _cve_id_link("CVE-2021-44228")
    assert _cve_id_link("junk") == "junk"
