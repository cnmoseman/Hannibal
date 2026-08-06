"""Report aggregation collects cve_correlate findings into the 'cves' bucket that the
'CVE Correlation' report section renders."""
import json

from src.api.routes.report_full import _aggregate_findings


def _run_with(events):
    return [{"target": "acme.com", "findings_json": json.dumps(events)}]


def test_aggregate_collects_cve_correlate():
    events = [{"check": "cve_correlate", "data": {"count": 1, "source": "nvd", "products": [
        {"product": "Apache", "version": "2.4.49", "cves": [
            {"cve_id": "CVE-2021-41773", "cvss": 7.5, "kev": True, "summary": "path traversal"}]}]}}]
    agg = _aggregate_findings(_run_with(events))
    assert agg["cves"], "cve_correlate products should populate agg['cves']"
    assert agg["cves"][0]["cves"][0]["cve_id"] == "CVE-2021-41773"


def test_aggregate_skips_products_without_cves():
    events = [{"check": "cve_correlate", "data": {"count": 0, "source": "nvd", "products": [
        {"product": "nginx", "version": "1.99", "cves": []}]}}]
    agg = _aggregate_findings(_run_with(events))
    assert agg["cves"] == []
