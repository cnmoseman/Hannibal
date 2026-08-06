"""Tests for the server-side PDF export of the executive report.

The rendering itself (headless Chromium via Playwright) is an integration concern not
exercised here; these cover the pure pieces: the pdf_mode HTML variant drops the
on-screen chrome / in-HTML running header/footer (the Chromium engine paints those from
templates instead), the print templates carry the right content, and Chromium discovery
honours the HANNIBAL_CHROMIUM override.
"""
import json
import os

from src.api.routes.exec_report import _build_exec_report_html, exec_pdf_templates
from src.osint import pdf_export

ENG = {"name": "Acme Corp",
       "scope_json": json.dumps({"domains": ["acme.com"], "engagement_type": "passive_osint"})}


def test_screen_build_has_download_button_and_runhead():
    out = _build_exec_report_html(ENG, [], [])  # default = on-screen variant
    assert "class='xtoolbar'" in out  # the actual toolbar element, not just the CSS rule
    assert "Download PDF" in out and "format" in out  # button re-requests format=pdf
    assert "class='exec-runhead'" in out and "class='xscreenhead'" in out


def test_pdf_mode_drops_screen_chrome_and_css_header_footer():
    out = _build_exec_report_html(ENG, [], [], pdf_mode=True)
    # On-screen / browser-print chrome elements must be gone (CSS rules may remain, but
    # nothing should *use* them) — the Chromium engine paints header/footer from templates.
    assert "class='xtoolbar'" not in out
    assert "Download PDF" not in out
    assert "class='exec-runhead'" not in out
    assert "class='xscreenhead'" not in out
    # The CSS @page running-header machinery must not be emitted (no duplicate header/footer).
    assert "@top-left" not in out
    assert "@bottom-center" not in out
    # Body content still renders.
    assert "<h2>1. Executive Summary</h2>" in out


def test_exec_pdf_templates_content():
    header, footer = exec_pdf_templates("Acme Corp", "Highly Confidential")
    assert "Acme Corp" in header and "Report" in header
    assert "Highly Confidential" in footer
    # Engine-filled page-number spans must be present (Chromium replaces these).
    assert 'class="pageNumber"' in footer and 'class="totalPages"' in footer


def test_header_footer_overrides_in_pdf_templates():
    ov = {"header_text": "Acme Q1 Briefing", "footer_left": "Acme Internal",
          "footer_center": "TOP SECRET"}
    header, footer = exec_pdf_templates("Acme Corp", "Confidential", ov)
    assert "Acme Q1 Briefing" in header and "Acme Corp" not in header  # default replaced
    assert "Acme Internal" in footer
    assert "TOP SECRET" in footer and "Confidential" not in footer
    assert 'class="pageNumber"' in footer  # page numbers default on


def test_page_numbers_off_drops_numbering_everywhere():
    ov = {"page_numbers": False}
    _, footer = exec_pdf_templates("Acme Corp", "Confidential", ov)
    assert "pageNumber" not in footer and "totalPages" not in footer
    # On-screen / browser-print path (the @page margin boxes) also drops the page counter.
    out = _build_exec_report_html(ENG, [], [], overrides=ov)
    assert "counter(page)" not in out


def test_header_footer_overrides_in_onscreen_runbars():
    ov = {"header_text": "Custom Header", "footer_left": "Custom Foot"}
    out = _build_exec_report_html(ENG, [], [], overrides=ov)
    assert "<div class='exec-runhead'>Custom Header</div>" in out
    assert "Custom Foot" in out


def test_header_footer_keys_survive_override_whitelist():
    from src.osint.report_overrides import clean_overrides
    cleaned = clean_overrides({"header_text": "H", "footer_left": "F", "footer_center": "C",
                               "page_numbers": False, "bogus_key": "nope"})
    assert cleaned["header_text"] == "H" and cleaned["footer_center"] == "C"
    assert cleaned["page_numbers"] is False
    assert "bogus_key" not in cleaned  # whitelist still drops unknown keys


def test_chromium_path_env_override(tmp_path):
    fake = tmp_path / "chromium"
    fake.write_text("#!/bin/sh\n")
    old = os.environ.get("HANNIBAL_CHROMIUM")
    os.environ["HANNIBAL_CHROMIUM"] = str(fake)
    try:
        assert pdf_export.chromium_path() == str(fake)
    finally:
        if old is None:
            os.environ.pop("HANNIBAL_CHROMIUM", None)
        else:
            os.environ["HANNIBAL_CHROMIUM"] = old


def test_chromium_path_missing_override_falls_through(tmp_path):
    """A bogus override is ignored (doesn't exist) → falls back to system discovery."""
    old = os.environ.get("HANNIBAL_CHROMIUM")
    os.environ["HANNIBAL_CHROMIUM"] = str(tmp_path / "nope")
    try:
        # Either a real system chromium or None — never the non-existent override.
        assert pdf_export.chromium_path() != str(tmp_path / "nope")
    finally:
        if old is None:
            os.environ.pop("HANNIBAL_CHROMIUM", None)
        else:
            os.environ["HANNIBAL_CHROMIUM"] = old
