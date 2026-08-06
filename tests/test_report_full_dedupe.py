"""Full-report cleanup: repeated scans of one target duplicated stable per-domain
/ per-IP facts, and empty Censys shells + malformed AI-Recon tables rendered.
These guard the aggregation dedupe + the render fixes."""
from __future__ import annotations

import json

from src.api.routes import report_full as rf


def _runs(events):
    """One osint run per event (simulates N historical scans of the same target)."""
    return [{"id": i + 1, "event_type": "executed", "tool": "recon", "target": "acme.com",
             "findings_json": json.dumps([ev])} for i, ev in enumerate(events)]


# ── mail_auth ─────────────────────────────────────────────────────────────────

def test_mail_auth_collapses_identical_scans():
    m = {"domain": "acme.com", "spf": "v=spf1 -all", "dmarc_policy": "reject",
         "dkim": ["s1"], "mx": ["mx.acme.com"]}
    agg = rf._aggregate_findings(_runs([{"check": "mail_auth", "data": m} for _ in range(8)]))
    assert len(agg["mail"]) == 1


def test_mail_auth_keeps_distinct_domains():
    events = [{"check": "mail_auth", "data": {"domain": "acme.com"}},
              {"check": "mail_auth", "data": {"domain": "corp.acme.com"}}]
    agg = rf._aggregate_findings(_runs(events))
    assert len(agg["mail"]) == 2


# ── censys ────────────────────────────────────────────────────────────────────

def test_censys_error_and_no_data_shells_excluded():
    events = [
        {"check": "censys", "data": {"configured": True, "error": "invalid Censys credentials"}},
        {"check": "censys", "data": {"configured": True, "ip": "1.2.3.4",
                                     "services": [], "note": "no Censys data for host"}},
    ]
    assert rf._aggregate_findings(_runs(events))["censys"] == []


def test_censys_real_data_included_and_deduped_by_ip():
    d = {"configured": True, "ip": "1.2.3.4", "asn": 123, "as_name": "ACME",
         "country": "US", "services": [{"port": 443, "service": "https"}]}
    agg = rf._aggregate_findings(_runs([{"check": "censys", "data": d} for _ in range(5)]))
    assert len(agg["censys"]) == 1


# ── ai_recon ──────────────────────────────────────────────────────────────────

def test_ai_recon_creds_deduped_across_runs():
    c = {"type": "api_key", "detail": "AKIAEXAMPLE", "url": ""}
    events = [{"check": "ai_recon", "data": {"credentials": [c, c]}} for _ in range(4)]
    agg = rf._aggregate_findings(_runs(events))
    assert len(agg["ai_recon_creds"]) == 1


def test_ai_recon_table_renders_real_rows_not_python_repr():
    html = rf._ai_recon_table([{"type": "api_key", "detail": "AKIAEXAMPLE", "url": ""}])
    assert "<tr" in html and "<td>api_key</td>" in html
    assert "['" not in html and "[[" not in html          # no leaked list repr


def test_ai_recon_table_drops_empty_url_column():
    no_url = rf._ai_recon_table([{"type": "api_key", "detail": "x", "url": ""}])
    assert "<th>url</th>" not in no_url
    with_url = rf._ai_recon_table([{"type": "cloud", "detail": "y", "url": "aws.amazon.com"}])
    assert "<th>url</th>" in with_url
