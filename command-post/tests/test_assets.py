"""Per-asset triage aggregation behind the Command Post asset grid (core.assets)."""

from __future__ import annotations

from core import assets as A


def _f(asset, severity="info", *, tech=None, cve_ids=None, kev=False):
    data = {}
    if tech is not None:
        data["tech"] = tech
    if cve_ids is not None:
        data["cve_ids"] = cve_ids
    if kev:
        data["kev"] = True
    return {"asset": asset, "severity": severity, "data": data}


def test_collapses_findings_into_one_row_per_asset():
    rows = A.asset_grid([_f("10.0.0.1", "high"), _f("10.0.0.1", "low"),
                         _f("10.0.0.2", "medium")])
    by = {r["asset"]: r for r in rows}
    assert by["10.0.0.1"]["count"] == 2 and by["10.0.0.1"]["worst"] == "high"
    assert by["10.0.0.2"]["count"] == 1


def test_unions_tech_and_cves_and_flags_kev():
    rows = A.asset_grid([
        _f("web-01", "critical", tech=["WordPress"], cve_ids=["CVE-2021-26855"], kev=True),
        _f("web-01", "high", tech="apache", cve_ids=["cve-2021-26855", "CVE-2020-0001"]),
    ])
    r = rows[0]
    assert r["asset"] == "web-01"
    assert r["tech"] == ["apache", "wordpress"]          # lower-cased, unioned, sorted
    assert r["cves"] == ["CVE-2020-0001", "CVE-2021-26855"]  # upper-cased, deduped
    assert r["kev"] is True


def test_priority_orders_kev_and_blast_radius_up():
    # A KEV critical outranks a lone non-KEV critical; volume lifts a high.
    rows = A.asset_grid([
        _f("kev-crit", "critical", kev=True),
        _f("lone-crit", "critical"),
        *[_f("busy-high", "high") for _ in range(6)],
    ])
    order = [r["asset"] for r in rows]
    assert order[0] == "kev-crit"                 # KEV surcharge wins
    assert order.index("busy-high") < len(order)  # present, lifted by volume
    assert rows[0]["priority"] > rows[order.index("lone-crit")]["priority"]


def test_badges_assigned_operators_by_name_and_cve():
    findings = [_f("1.1.1.1", "high", cve_ids=["CVE-2021-1"]),
                _f("2.2.2.2", "high")]
    asgs = [{"operator_id": "alice", "target_type": "ip", "target_value": "2.2.2.2"},
            {"operator_id": "bob", "target_type": "cve", "target_value": "cve-2021-1"}]
    by = {r["asset"]: r for r in A.asset_grid(findings, asgs)}
    assert by["2.2.2.2"]["operators"] == ["alice"]   # name match
    assert by["1.1.1.1"]["operators"] == ["bob"]     # cve match lands on the asset


def test_skips_blank_asset_and_tolerates_non_dict_data():
    rows = A.asset_grid([{"asset": "", "severity": "high", "data": {}},
                         {"asset": "x", "severity": "high", "data": None}])
    assert [r["asset"] for r in rows] == ["x"]        # blank dropped, None data safe
    assert rows[0]["tech"] == [] and rows[0]["cves"] == []


def test_asset_detail_gathers_all_findings_and_enrichment():
    findings = [
        _f("web-01", "critical", tech=["WordPress"], cve_ids=["CVE-1"], kev=True),
        {"asset": "web-01", "severity": "low", "source": "nuclei", "title": "info leak",
         "reported_by": ["bob", "alice"],
         "data": {"endpoint": "https://web-01/wp-login.php", "description": "exposed",
                  "remediation": "restrict", "cvss": 4.3}},
        _f("other", "high"),   # different asset, must not bleed in
    ]
    d = A.asset_detail(findings, "WEB-01")     # case-insensitive
    assert d["asset"] == "web-01" and d["count"] == 2 and d["kev"] is True
    assert len(d["findings"]) == 2
    top = d["findings"][0]                      # most-severe first
    assert top["severity"] == "critical" and top["cve_ids"] == ["CVE-1"]
    leak = d["findings"][1]
    assert leak["endpoint"] == "https://web-01/wp-login.php"
    assert leak["remediation"] == "restrict" and leak["cvss"] == 4.3
    assert leak["reported_by"] == ["alice", "bob"]


def test_asset_detail_none_for_unknown_asset():
    assert A.asset_detail([_f("a", "high")], "nope") is None
    assert A.asset_detail([_f("a", "high")], "") is None


def test_asset_detail_merges_host_blob_first_non_empty_per_field():
    findings = [
        {"asset": "web-01", "severity": "critical", "data": {
            "tech": ["WordPress"],
            "host": {"scheme": "https", "http_status": 200, "server": "",
                     "ports": [{"port": 443, "service": "https"}], "screenshot": True}}},
        {"asset": "web-01", "severity": "low", "data": {
            "host": {"scheme": "http", "server": "nginx", "os": "linux",
                     "ports": []}}},  # scheme already set -> first wins; server fills in
    ]
    d = A.asset_detail(findings, "web-01")
    h = d["host"]
    assert h["scheme"] == "https"          # first non-empty wins across findings
    assert h["http_status"] == 200
    assert h["server"] == "nginx"          # blank on the first finding, filled by the second
    assert h["os"] == "linux"
    assert h["ports"] == [{"port": 443, "service": "https"}]  # empty list skipped
    assert h["screenshot"] is True


def test_asset_detail_omits_host_when_no_host_data():
    d = A.asset_detail([_f("web-01", "high", tech=["apache"])], "web-01")
    assert "host" not in d


def test_admin_assets_endpoint_is_lead_gated_and_reflects_pushed_tech(monkeypatch):
    import importlib
    import pytest

    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    c = TestClient(importlib.import_module("command_post.app").create_app())

    alice = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
    push = {"engagement_id": "eng-1", "findings": [{
        "fingerprint": "f1", "source": "nuclei", "severity": "critical",
        "title": "wp login exposed", "asset": "web-01",
        "data": {"tech": ["WordPress"], "cve_ids": ["CVE-2021-26855"], "kev": True}}]}
    assert c.post("/v1/push", json=push, headers=alice).status_code == 200

    assert c.get("/admin/assets").status_code == 401                 # lead-gated
    r = c.get("/admin/assets", params={"engagement_id": "eng-1"}, auth=("lead-user", "lead-pw"))
    assert r.status_code == 200
    row = r.json()["assets"][0]
    assert row["asset"] == "web-01"
    assert "wordpress" in row["tech"] and row["kev"] is True
    assert row["cves"] == ["CVE-2021-26855"]
