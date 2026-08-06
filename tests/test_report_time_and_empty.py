"""Report time-format setting (timezone + 12/24h) and empty-section omission."""
from __future__ import annotations

import json

import pytest

from src.api.routes import report_full as rf
from src.api.routes.report_common import fmt_ts


# ── timestamp formatting ──────────────────────────────────────────────────────

def test_fmt_ts_24h_utc():
    assert fmt_ts("2026-07-08T14:32:05+00:00", "UTC", "24") == "2026-07-08 14:32:05 UTC"


def test_fmt_ts_12h_ampm():
    assert fmt_ts("2026-07-08T14:32:05+00:00", "UTC", "12") == "2026-07-08 02:32:05 PM UTC"


def test_fmt_ts_converts_timezone():
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo("America/Chicago")
    except Exception:
        pytest.skip("no tz database available")
    s = fmt_ts("2026-07-08T14:32:05+00:00", "America/Chicago", "24")
    assert "09:32:05" in s              # 14:32 UTC → 09:32 CDT (July / DST)


def test_fmt_ts_bad_input_is_passed_through():
    assert fmt_ts("not-a-timestamp", "UTC", "24") == "not-a-timestamp"


def test_report_generated_line_honors_setting():
    runs = [{"id": 1, "event_type": "executed", "tool": "m", "target": "acme.com",
             "findings_json": json.dumps([{"check": "manual_import",
                                           "data": {"hosts": ["a.acme.com"], "ips": []}}])}]
    html = rf._build_report_html({"id": "e", "name": "Acme"}, runs, [], commands=[],
                                 tz="UTC", hour="12")
    assert "Generated: 2026-" in html and ("AM" in html or "PM" in html)


# ── empty-section omission ────────────────────────────────────────────────────

@pytest.fixture
def _restore():
    original = rf.REPORT_HIDE_EMPTY
    yield
    rf.REPORT_HIDE_EMPTY = original


def _one_data_section_report():
    ev = {"check": "manual_import", "data": {"hosts": ["a.acme.com"], "ips": []}}
    runs = [{"id": 1, "event_type": "executed", "tool": "m", "target": "acme.com",
             "findings_json": json.dumps([ev])}]
    return rf._build_report_html({"id": "e", "name": "Acme"}, runs, [], commands=[])


def test_empty_sections_dropped(_restore):
    rf.REPORT_HIDE_EMPTY = True
    html = _one_data_section_report()
    assert "Manually Added Targets" in html      # has data → shown
    assert ">Emails<" not in html                # no emails → section omitted entirely


def test_flag_off_keeps_empty_sections(_restore):
    rf.REPORT_HIDE_EMPTY = False
    html = _one_data_section_report()
    assert ">Emails<" in html                    # classic layout keeps every section
