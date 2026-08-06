"""Technical-report section picker — the `include` filter on _build_report_html and the
catalogue that drives the UI's checkboxes. Selecting a subset must keep exactly the chosen
sections (plus any not-yet-catalogued ones, which fail open), and omitting the filter must
render the full report unchanged."""
from __future__ import annotations

import json

from src.api.routes import report_full as rf

_ENG = {"id": "eng-pick", "name": "Section Picker Corp"}
_RUNS = [{
    "id": 1, "event_type": "executed", "tool": "recon", "target": "example.com",
    "findings_json": json.dumps([
        {"check": "subdomains", "data": {"subdomains": [
            {"host": "www.example.com", "ip": "1.2.3.4"}]}},
        {"check": "nuclei", "data": {"findings": [
            {"severity": "critical", "name": "RCE", "matched_at": "http://api.example.com", "tags": ["cve"]}]}},
    ]),
}]
_FINDINGS = [{"source": "dehashed", "email": "a@example.com", "password": "hunter2"}]


def _render(include=None):
    return rf._build_report_html(_ENG, _RUNS, _FINDINGS, commands=[], include=include)


def test_catalogue_ids_match_sec_id():
    """Every catalogue id is _sec_id(label) — the same id the emit-loop derives, so the
    filter actually matches real sections."""
    cat = rf.report_section_catalogue()
    assert cat, "catalogue must not be empty"
    for group in cat:
        assert group["group"] and group["sections"]
        for s in group["sections"]:
            assert s["id"] == rf._sec_id(s["label"])


def test_no_filter_renders_all_sections():
    """include=None is the default full report — Subdomains and the Nuclei section both show."""
    html = _render(include=None)
    assert "id='sec-subdomains'" in html
    assert "id='sec-vulnerability-findings-nuclei'" in html


def test_include_keeps_only_selected_sections():
    """Picking just Subdomains drops the Nuclei section but keeps Subdomains."""
    html = _render(include={"sec-subdomains"})
    assert "id='sec-subdomains'" in html
    assert "id='sec-vulnerability-findings-nuclei'" not in html


def test_empty_include_hides_all_catalogued_sections():
    """An explicit empty selection drops every catalogued section (nothing selected)."""
    html = _render(include=set())
    assert "id='sec-subdomains'" not in html
    assert "id='sec-vulnerability-findings-nuclei'" not in html


def test_uncatalogued_section_fails_open(monkeypatch):
    """A section whose id isn't in the catalogue is always kept, even under a subset filter,
    so adding a new section can never make it silently vanish from a picked report."""
    # Shrink the catalogue so 'Subdomains' is no longer catalogued.
    monkeypatch.setattr(rf, "_REPORT_SECTION_GROUPS",
                        [("Only Nuclei", ["Vulnerability Findings (Nuclei)"])])
    html = _render(include={"sec-vulnerability-findings-nuclei"})
    # Nuclei was selected; Subdomains is now uncatalogued → fails open (kept).
    assert "id='sec-vulnerability-findings-nuclei'" in html
    assert "id='sec-subdomains'" in html
