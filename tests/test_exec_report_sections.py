"""Findings-Report (executive) section picker — the `include` filter on _build_exec_report_html
and the catalogue that drives the UI checklist. Selecting a subset keeps exactly the chosen
sections (plus any dynamic finding sections, which fail open); omitting the filter renders the
full report."""
from __future__ import annotations

import json

from src.api.routes.exec_report import (
    _build_exec_report_html, exec_report_section_catalogue, _exec_sec_id)

ENG = {"name": "Acme Corp",
       "scope_json": json.dumps({"domains": ["acme.com"], "engagement_type": "passive_osint"})}

# Section headings render as "<h2>N. Title</h2>"; the title also appears in the TOC, which is
# built from the SAME filtered list — so a dropped section leaves neither. These markers avoid
# false positives from CSS or appendix prose.
_EXEC_SUMMARY = "Executive Summary</h2>"
_SCOPE = "Scope, Tools and Methodology</h2>"


def test_catalogue_ids_match_slug():
    cat = exec_report_section_catalogue()
    assert cat, "catalogue must not be empty"
    for s in cat:
        assert s["id"] == _exec_sec_id(s["label"])


def test_no_filter_renders_core_sections():
    out = _build_exec_report_html(ENG, [], [])
    assert _EXEC_SUMMARY in out
    assert _SCOPE in out


def test_include_keeps_only_selected_sections():
    out = _build_exec_report_html(ENG, [], [], include={"executive-summary"})
    assert _EXEC_SUMMARY in out
    assert _SCOPE not in out


def test_empty_include_drops_all_catalogued_sections():
    out = _build_exec_report_html(ENG, [], [], include=set())
    assert _EXEC_SUMMARY not in out
    assert _SCOPE not in out
    # The report still renders its always-on appendices.
    assert "Appendix B" in out
