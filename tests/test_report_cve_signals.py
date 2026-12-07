"""The report's grouped CVE table names who says a CVE is exploited, and shows trending."""
from __future__ import annotations

from src.api.routes.report_findings_body import _cve_grouped_body


def _body(cves):
    html, _n = _cve_grouped_body(cves, {})
    return html


def test_exploited_catalogues_are_named_and_unioned():
    html = _body([
        {"product": "openssl", "version": "1.0.1", "cves": [
            {"cve_id": "CVE-2014-0160", "cvss": 7.5, "kev": True, "epss": 0.94,
             "exploited": True, "exploited_by": ["cisa-kev"]}]},
        {"product": "openssl", "version": "1.0.1f", "cves": [
            {"cve_id": "CVE-2014-0160", "cvss": 7.5, "exploited": True,
             "exploited_by": ["previdian"], "trending": True}]},
    ])
    assert "KEV · exploited (cisa-kev, previdian) · trending" in html


def test_exploited_without_names_and_plain_cve():
    html = _body([{"product": "x", "version": "1", "cves": [
        {"cve_id": "CVE-2020-0001", "cvss": 5.0, "exploited": True},
        {"cve_id": "CVE-2020-0002", "cvss": 4.0}]}])
    assert "CVSS 5.0 · exploited" in html
    assert "exploited (" not in html and "trending" not in html
