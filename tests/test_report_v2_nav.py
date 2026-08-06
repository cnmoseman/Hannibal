"""Report v2 navigation layer — clickable summary tiles, severity roll-up and the
sticky table-of-contents rail. These are purely additive chrome gated behind the
``REPORT_V2`` flag; flipping it off must produce the classic report unchanged, so
these tests double as a guard on the easy-revert path."""
from __future__ import annotations

import json

import pytest

from src.api.routes import report_full as rf

_ENG = {"id": "eng-v2", "name": "V2 Nav Corp"}
_RUNS = [{
    "id": 1, "event_type": "executed", "tool": "recon", "target": "example.com",
    "findings_json": json.dumps([
        {"check": "subdomains", "data": {"subdomains": [
            {"host": "www.example.com", "ip": "1.2.3.4"},
            {"host": "api.example.com", "ip": "1.2.3.5"}]}},
        {"check": "nuclei", "data": {"findings": [
            {"severity": "critical", "name": "RCE", "matched_at": "http://api.example.com", "tags": ["cve"]},
            {"severity": "high", "name": "SQLi", "matched_at": "http://www.example.com", "tags": []}]}},
        {"check": "cve_correlate", "data": {"products": [
            {"product": "nginx", "version": "1.18",
             "cves": [{"cve_id": "CVE-2021-1", "cvss": 9.8, "kev": True}]}]}},
    ]),
}]
_FINDINGS = [{"source": "dehashed", "email": "a@example.com", "password": "hunter2"}]

# Chrome that must appear only when REPORT_V2 is on.
_V2_MARKERS = [
    "class='sevstrip'",     # severity roll-up
    "<a class='card'",      # summary tiles are now anchors
    "<nav class='toc'>",    # sticky table-of-contents rail
    "id='tocToggle'",       # narrow-screen contents toggle
    "a.classList.add('active')",  # click-only TOC highlight (replaced the scroll-spy observer)
    ".sevtile",             # v2 css block
]


@pytest.fixture
def _restore_flag():
    original = rf.REPORT_V2
    yield
    rf.REPORT_V2 = original


def _render():
    return rf._build_report_html(_ENG, _RUNS, _FINDINGS, commands=[])


def test_v2_layer_renders_navigation_chrome(_restore_flag):
    rf.REPORT_V2 = True
    html = _render()
    for marker in _V2_MARKERS:
        assert marker in html, f"expected v2 marker {marker!r} in report"
    # Severity tiles reflect the real counts and deep-link to the finding sections.
    assert "sec-vulnerability-findings-nuclei" in html
    assert "sec-cve-correlation" in html
    # Tiles jump to their sections — those anchor ids must actually exist as sections.
    assert "id='sec-subdomains'" in html


def test_classic_layer_omits_all_v2_chrome(_restore_flag):
    """Flipping the flag off is a complete revert: none of the v2 chrome renders."""
    rf.REPORT_V2 = False
    html = _render()
    for marker in _V2_MARKERS:
        assert marker not in html, f"classic report leaked v2 marker {marker!r}"
    # The classic non-clickable card block is still present.
    assert "<div class='card'>" in html


def test_section_anchor_id_is_inert_in_classic(_restore_flag):
    """Section ids are always emitted (harmless deep-link targets) in both modes."""
    rf.REPORT_V2 = False
    assert "id='sec-subdomains'" in _render()
    rf.REPORT_V2 = True
    assert "id='sec-subdomains'" in _render()


def test_v2_collapses_every_section_by_default(_restore_flag):
    """Overview-first: v2 starts with all sections closed; classic keeps its
    per-section open/closed defaults (so at least one section is open)."""
    rf.REPORT_V2 = True
    assert "<details class='sec' open" not in _render()
    rf.REPORT_V2 = False
    assert "<details class='sec' open" in _render()


def test_v2_consolidates_the_search_bar(_restore_flag):
    """v2 folds Filter, Contents and Save-PDF into the one slim sticky bar and
    drops the separate floating toolbar; the chip row is hidden until toggled."""
    rf.REPORT_V2 = True
    html = _render()
    assert "id='filterToggle'" in html
    assert "id='dlBtn'" in html                       # Download (.zip) replaces Print-to-PDF
    assert "window.print()" not in html               # no browser print path
    assert "/api/osint/report/bundle/" in html        # Download hits the offline-bundle endpoint
    assert "data-filename='hannibal_report_" in html  # names the file like the endpoint does
    assert "Preparing" in html                         # click shows a progress state while zipping
    assert "<div class='toolbar'>" not in html        # floating button gone
    assert "#fchips{display:none" in html             # chip row hidden by default

    rf.REPORT_V2 = False
    html = _render()
    assert "id='filterToggle'" not in html
    assert "<div class='toolbar'>" in html           # classic keeps the floating button
