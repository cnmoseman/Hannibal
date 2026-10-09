"""Surus report polish: the standalone report's chrome (Download-PDF, severity strip,
no dead TOC CSS) and the exec-report limitations appendix telling the truth about whether
an overt Surus scan ran. Hermetic — _surus_findings is stubbed so no DB/scan is needed.
"""
import re

import src.api.routes.report_full as rf
import src.api.routes.exec_report as er

_SURUS = [
    {"source": "surus-nuclei", "title": "SQLi in search", "severity": "high",
     "asset": "shop.example", "endpoint": "https://shop.example/?s=1'"},
    {"source": "surus-cve", "title": "CVE-2021-44228", "severity": "critical",
     "asset": "shop.example", "cvss": 10.0, "cve_ids": ["CVE-2021-44228"],
     "unique_id_from_tool": "CVE-2021-44228"},
    {"source": "surus-path", "title": "Exposed path /admin", "severity": "low",
     "asset": "shop.example", "endpoint": "https://shop.example/admin"},
]


def test_surus_report_chrome(monkeypatch):
    monkeypatch.setattr(rf, "_surus_findings", lambda eid, *a, **k: list(_SURUS))
    html = rf._build_surus_report_html({"id": "e1", "name": "Acme"})
    assert 'href="/api/surus/report/e1?fmt=pdf"' in html or "?fmt=pdf" in html  # Download PDF
    assert "Download PDF" in html
    assert "Targets assessed: shop.example" in html                            # scope line
    assert "sevstrip" in html and "3" in html                                  # severity strip
    assert ".toc{" not in html                                                 # dead V2 chrome dropped


def test_surus_report_empty_state(monkeypatch):
    monkeypatch.setattr(rf, "_surus_findings", lambda eid, *a, **k: [])
    html = rf._build_surus_report_html({"id": "e1", "name": "Acme"})
    assert "No Surus findings yet" in html
    assert "Targets assessed" not in html          # nothing assessed → no scope line


def test_surus_section_in_technical_report(monkeypatch):
    """The technical report's Surus section must honor the report_full._surus_findings
    patch seam. Regression for the report_surus split: _surus_section_html's own
    _surus_findings lookup moved to another module, so _build_report_html now fetches the
    findings itself (in report_full's namespace) and passes them in — without that, this
    stub would be bypassed and the section would silently read the real (locked) DB."""
    monkeypatch.setattr(rf, "_surus_findings", lambda eid, *a, **k: list(_SURUS))
    html = rf._build_report_html({"id": "e1", "name": "Acme"}, [], [], commands=[])
    assert "Surus / Offensive Scan" in html
    assert "SQLi in search" in html


def _exec_html(monkeypatch, surus):
    # exec_report imports _surus_findings lazily from report_full at call time, so patch
    # it at the source module.
    monkeypatch.setattr(rf, "_surus_findings", lambda eid, *a, **k: list(surus))
    return er._build_exec_report_html({"id": "e1", "name": "Acme", "scope_json": "{}"}, [], [])


def test_exec_appendix_truthful_with_surus(monkeypatch):
    html = _exec_html(monkeypatch, _SURUS)
    assert "Active + passive" in html               # accurate scope note
    assert "direct" in html.lower()
    assert "Passive only." not in html              # the contradictory claim is gone


def test_exec_appendix_passive_without_surus(monkeypatch):
    html = _exec_html(monkeypatch, [])
    assert "Passive only." in html                  # unchanged for pure-OSINT engagements
    assert "Active + passive" not in html


def _exec_summary_parts(has_surus, promoted_sev):
    return er._exec_summary({"subs": {}, "ports": [], "web": [], "emails": [], "people": [],
                             "nuclei": [], "lookalikes": [], "wayback": {"sensitive": []},
                             "zone": {}, "email_format": ""},
                            "acme.example", [], has_surus=has_surus, promoted_sev=promoted_sev)


def test_exec_summary_reflects_promoted_criticals(monkeypatch):
    """A Surus-only engagement (no nuclei aggregate) with promoted criticals must NOT claim
    'no high-severity exposures', and the overview must read active+passive."""
    paras, bullets, bottom = _exec_summary_parts(True, {"critical": 3, "high": 1})
    joined = " ".join(paras) + " " + " ".join(t + " " + d for t, d in bullets) + " " + bottom
    assert "overt, direct testing" in joined                    # active-aware overview
    assert "4 high-severity finding(s) confirmed" in joined     # counts promoted, not nuclei
    assert "No high-severity external exposures" not in joined
    assert "remediate the confirmed high/critical findings" in bottom


def test_exec_summary_no_findings_keeps_clean_note():
    """No promoted high/crit and no other signals → the honest 'nothing high-severity' note."""
    paras, bullets, bottom = _exec_summary_parts(False, {})
    joined = " ".join(t for t, _ in bullets)
    assert "No high-severity external exposures" in joined
