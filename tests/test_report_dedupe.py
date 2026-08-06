"""Folded-findings layer — Nuclei templates that fire on many hosts render as one
collapsible group instead of N flat rows. Gated behind the independent
``REPORT_DEDUPE`` flag; flipping it off restores the classic flat table. These
tests guard the two invariants that make folding safe for a client deliverable:
no host is ever dropped, and the flag-off path is a complete revert."""
from __future__ import annotations

import json

import pytest

from src.api.routes import report_full as rf

_ENG = {"id": "eng-nd", "name": "Dedupe Corp"}
# One template ("Missing X-Frame-Options") fires on 4 hosts; an RCE on 1.
# Flat view = 5 rows; folded view = 2 groups covering all 5 occurrences.
_NUCLEI = [{"severity": "medium", "name": "Missing X-Frame-Options",
            "matched_at": f"http://h{i}.example.com", "tags": ["misconfig"]} for i in range(4)]
_NUCLEI.append({"severity": "critical", "name": "Remote Code Execution",
                "matched_at": "http://api.example.com", "tags": ["cve", "rce"]})
_RUNS = [{"id": 1, "event_type": "executed", "tool": "recon", "target": "example.com",
          "findings_json": json.dumps([{"check": "nuclei", "data": {"findings": _NUCLEI}}])}]


@pytest.fixture
def _restore_flag():
    original = rf.REPORT_DEDUPE
    yield
    rf.REPORT_DEDUPE = original


def _render():
    return rf._build_report_html(_ENG, _RUNS, [], commands=[])


def test_folds_repeated_template_into_one_group(_restore_flag):
    rf.REPORT_DEDUPE = True
    html = _render()
    assert html.count("class='srow ndgroup'") == 2          # 2 unique templates
    assert "2 unique findings across 5 occurrences" in html   # honest roll-up
    assert "4 hosts" in html and "1 host" in html             # per-group counts


def test_no_host_is_dropped_when_folded(_restore_flag):
    """Every affected host must remain in the DOM (searchable, print-expanded)."""
    rf.REPORT_DEDUPE = True
    html = _render()
    for i in range(4):
        assert f"http://h{i}.example.com" in html
    assert "http://api.example.com" in html
    assert html.count("class='ndhost'") == 5                  # all 5 occurrences present


def test_critical_group_sorts_above_medium(_restore_flag):
    rf.REPORT_DEDUPE = True
    html = _render()
    assert html.index("Remote Code Execution") < html.index("Missing X-Frame-Options")


def test_flag_off_restores_classic_flat_table(_restore_flag):
    rf.REPORT_DEDUPE = False
    html = _render()
    assert "class='srow ndgroup'" not in html
    assert "unique findings across" not in html
    # Classic view is one <tr> per hit — all five, in a real table.
    assert html.count("<tr class='srow'>") >= 5


# ── CVE correlation folding ──────────────────────────────────────────────────
# nginx is fingerprinted on TWO hosts, so its CVE is looked up twice → the flat
# table repeats CVE-2021-23017; folding collapses it to one group. Apache adds a
# second, lower-severity CVE. Both CVEs are KEV.
_CVE_NGINX = {"product": "nginx", "version": "1.18.0",
              "cves": [{"cve_id": "CVE-2021-23017", "cvss": 9.8, "kev": True,
                        "severity": "critical", "summary": "Resolver off-by-one heap write."}]}
_CVE_APACHE = {"product": "Apache", "version": "2.4.49",
               "cves": [{"cve_id": "CVE-2021-41773", "cvss": 7.5, "kev": True,
                         "severity": "high", "summary": "Path traversal in httpd."}]}
_CVE_RUNS = [
    {"id": 10, "event_type": "executed", "tool": "recon", "target": "a.example.com",
     "findings_json": json.dumps([{"check": "cve_correlate", "data": {"products": [_CVE_NGINX]}}])},
    {"id": 11, "event_type": "executed", "tool": "recon", "target": "b.example.com",
     "findings_json": json.dumps([{"check": "cve_correlate",
                                   "data": {"products": [_CVE_NGINX, _CVE_APACHE]}}])},
]


def _render_cve():
    return rf._build_report_html(_ENG, _CVE_RUNS, [], commands=[])


def test_folds_repeated_cve_into_one_group(_restore_flag):
    rf.REPORT_DEDUPE = True
    html = _render_cve()
    # nginx CVE looked up on two hosts → one group, not two rows. Count the group's summary
    # span (the id now also recurs inside its per-CVE research link-chips, so a bare
    # substring count no longer equals the group count).
    assert html.count("class='ndname'>CVE-2021-23017") == 1
    assert "2 unique CVEs across 3 occurrences" in html
    assert "2 KEV" in html


def test_cve_group_lists_every_affected_product(_restore_flag):
    """No affected product may be dropped when folded."""
    rf.REPORT_DEDUPE = True
    html = _render_cve()
    assert "nginx 1.18.0" in html
    assert "Apache 2.4.49" in html


def test_critical_cve_sorts_above_high(_restore_flag):
    rf.REPORT_DEDUPE = True
    html = _render_cve()
    assert html.index("CVE-2021-23017") < html.index("CVE-2021-41773")


def test_cve_flag_off_restores_flat_table(_restore_flag):
    rf.REPORT_DEDUPE = False
    html = _render_cve()
    # Flat view repeats the nginx CVE once per lookup (two hosts).
    assert html.count("CVE-2021-23017") >= 2
    assert "unique CVEs across" not in html
    assert "class='srow ndgroup'" not in html


# ── Web Services fingerprint clustering ───────────────────────────────────────
# Three hosts share the exact fingerprint (403 / Forbidden / nginx); one differs.
# Folded view = 2 fingerprint groups covering all 4 services.
_WEB = [
    {"url": "http://a.example.com", "status": "403", "title": "Forbidden", "technologies": ["nginx"]},
    {"url": "http://b.example.com", "status": "403", "title": "Forbidden", "technologies": ["nginx"]},
    {"url": "http://c.example.com", "status": "403", "title": "Forbidden", "technologies": ["nginx"]},
    {"url": "http://app.example.com", "status": "200", "title": "Login", "technologies": ["php"]},
]
_WEB_RUNS = [{"id": 1, "event_type": "executed", "tool": "recon", "target": "example.com",
              "findings_json": json.dumps([{"check": "http_probe", "data": {"best": w}} for w in _WEB])}]


def _render_web():
    return rf._build_report_html(_ENG, _WEB_RUNS, [], commands=[])


def test_folds_web_by_fingerprint(_restore_flag):
    rf.REPORT_DEDUPE = True
    html = _render_web()
    assert html.count("class='srow ndgroup'") == 2            # 2 unique fingerprints
    assert "2 unique fingerprints across 4 services" in html
    assert "3 hosts" in html and "1 host" in html


def test_no_web_host_is_dropped_when_folded(_restore_flag):
    """Every probed URL must remain in the DOM (searchable, print-expanded)."""
    rf.REPORT_DEDUPE = True
    html = _render_web()
    for u in ("a.example.com", "b.example.com", "c.example.com", "app.example.com"):
        assert u in html
    assert html.count("class='ndhost'") == 4                  # all 4 services present


def test_biggest_web_group_sorts_first(_restore_flag):
    rf.REPORT_DEDUPE = True
    html = _render_web()
    assert html.index("Forbidden") < html.index("Login")      # 3-host group before 1-host


def test_web_flag_off_restores_flat_table(_restore_flag):
    rf.REPORT_DEDUPE = False
    html = _render_web()
    assert "class='srow ndgroup'" not in html
    assert "unique fingerprints across" not in html
    # Classic view is one <tr> per service — all four.
    assert html.count("<tr class='srow'>") >= 4
