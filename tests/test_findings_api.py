"""Findings API — collect / list / promote / flag over the unified store."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import findings as findings_route
from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.store import save_funnel


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
        f = Funnel("e1")
        f.seed(["app.acme.com"], [])
        n = f.nodes["app.acme.com"]
        for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
            n.advance_to(s)
        n.data.update({"scheme": "https", "score": 82,
                       "nuclei": {"count": 1, "findings": [
                           {"name": "ProxyLogon", "severity": "critical", "template": "cve-2021-26855"}]}})
        save_funnel(f, c)
    app = FastAPI()
    app.include_router(findings_route.router)
    return TestClient(app)


def test_collect_and_promote_schedule_reindex(client, monkeypatch):
    """Findings mutations must refresh the intel index so chat memory sees them (ADR 0007)."""
    calls = []
    monkeypatch.setattr("src.rag.store.schedule_reindex", lambda eid, *a, **k: calls.append(eid))

    client.post("/api/findings/e1/collect")
    assert "e1" in calls                       # collect derived findings → reindex scheduled

    calls.clear()
    got = client.get("/api/findings/e1").json()["findings"]
    client.post("/api/findings/e1/promote", json={"ids": [got[0]["id"]], "promoted": True})
    assert "e1" in calls                       # promote changed report state → reindex scheduled


def test_collect_list_promote_flow(client):
    r = client.post("/api/findings/e1/collect")
    assert r.status_code == 200 and r.json()["new"] >= 2

    r = client.get("/api/findings/e1")
    data = r.json()
    assert data["findings"] and data["rollup"]["worst"] == "critical"
    crit = next(f for f in data["findings"] if f["severity"] == "critical")

    # Nothing promoted yet → the report view is empty.
    assert client.get("/api/findings/e1?promoted_only=true").json()["findings"] == []
    r = client.post("/api/findings/e1/promote", json={"ids": [crit["id"]], "promoted": True})
    assert r.json()["changed"] == 1
    promoted = client.get("/api/findings/e1?promoted_only=true").json()["findings"]
    assert [f["id"] for f in promoted] == [crit["id"]]


def test_flag_marks_false_positive_and_hides_it(client):
    client.post("/api/findings/e1/collect")
    fid = client.get("/api/findings/e1").json()["findings"][0]["id"]
    r = client.post("/api/findings/e1/flag", json={"id": fid, "flag": "false_positive", "value": True})
    assert r.status_code == 200
    # A false-positive drops out of the default (active) list.
    remaining = [f["id"] for f in client.get("/api/findings/e1").json()["findings"]]
    assert fid not in remaining


def test_flag_rejects_unknown_flag(client):
    client.post("/api/findings/e1/collect")
    assert client.post("/api/findings/e1/flag",
                       json={"id": 1, "flag": "bogus", "value": True}).status_code == 400


def test_collect_unknown_engagement_404s(client):
    assert client.post("/api/findings/nope/collect").status_code == 404


def test_add_manual_finding(client):
    r = client.post("/api/findings/e1/manual",
                    json={"title": "SSRF in image proxy", "severity": "high", "asset": "app.acme.com",
                          "description": "user-supplied URL fetched server-side"})
    assert r.status_code == 200
    f = r.json()
    assert f["title"] == "SSRF in image proxy" and f["severity"] == "high" and f["promoted"] is True
    # It shows in the promoted (report) view.
    promoted = client.get("/api/findings/e1?promoted_only=true").json()["findings"]
    assert any(x["title"] == "SSRF in image proxy" for x in promoted)


def test_add_manual_finding_requires_title(client):
    assert client.post("/api/findings/e1/manual", json={"title": "  "}).status_code == 400


def test_list_enriches_missing_remediation_from_library(client):
    # The derived nuclei finding (category=vulnerability) carries no remediation of its own;
    # the list endpoint fills it from the writeup library at read time.
    client.post("/api/findings/e1/collect")
    crit = next(f for f in client.get("/api/findings/e1").json()["findings"]
                if f["severity"] == "critical")
    assert crit["remediation"] and crit["remediation_source"] == "library"


def test_promoted_report_renders_library_remediation(client):
    from src.api.routes import report_full
    # A promoted finding with empty remediation but a known category → the report's findings
    # section shows the library remediation.
    r = client.post("/api/findings/e1/manual",
                    json={"title": "Outdated web framework", "severity": "high",
                          "asset": "app.acme.com", "category": "vulnerability",
                          "remediation": "", "promoted": True})
    assert r.status_code == 200
    count, html = report_full._promoted_findings_html("e1")
    assert count >= 1
    assert "Recommendation:" in html             # remediation renders under the Recommendation label
    assert "apply the vendor patch" in html      # the by_category:vulnerability text


# ── machine exports (SARIF / JSON / CSV) ─────────────────────────────────────
import json as _json


def test_export_json(client):
    client.post("/api/findings/e1/collect")
    r = client.get("/api/findings/e1/export?fmt=json")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    assert 'attachment; filename="hannibal_findings_e1.json"' in r.headers["content-disposition"]
    doc = _json.loads(r.text)
    assert doc["tool"] == "Hannibal" and doc["engagement"] == "e1" and doc["count"] >= 1


def test_export_sarif(client):
    client.post("/api/findings/e1/collect")
    r = client.get("/api/findings/e1/export?fmt=sarif")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/sarif+json")
    doc = _json.loads(r.text)
    assert doc["version"] == "2.1.0" and doc["runs"][0]["results"]


def test_export_csv(client):
    client.post("/api/findings/e1/collect")
    r = client.get("/api/findings/e1/export?fmt=csv")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.text.splitlines()[0].startswith('"id","fingerprint","source"')


def test_export_defaults_to_json(client):
    client.post("/api/findings/e1/collect")
    r = client.get("/api/findings/e1/export")
    assert r.status_code == 200 and _json.loads(r.text)["tool"] == "Hannibal"


def test_export_rejects_bad_format(client):
    assert client.get("/api/findings/e1/export?fmt=xml").status_code == 400


def test_export_unknown_engagement_404s(client):
    assert client.get("/api/findings/nope/export?fmt=json").status_code == 404


# ── DefectDojo push ──────────────────────────────────────────────────────────
def test_defectdojo_push_disabled_400(client):
    # Default config has the integration disabled -> 400.
    assert client.post("/api/findings/e1/defectdojo", json={}).status_code == 400


def test_defectdojo_push_success(client, monkeypatch):
    from types import SimpleNamespace
    from src.api.routes import findings as findings_route
    from src.config import DefectDojoConfig

    client.post("/api/findings/e1/collect")

    cfg = SimpleNamespace(defectdojo=DefectDojoConfig(
        enabled=True, base_url="https://dojo.test", api_key_env="DEFECTDOJO_API_KEY"))
    monkeypatch.setattr(findings_route, "get_config", lambda: cfg)
    monkeypatch.setenv("DEFECTDOJO_API_KEY", "SECRET")

    captured = {}

    class _FakeClient:
        def __init__(self, base_url, api_key, **kw):
            captured["base_url"] = base_url
            captured["api_key"] = api_key
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def import_scan(self, sarif_text, **kw):
            captured["sarif"] = sarif_text
            captured["kw"] = kw
            return {"status_code": 201, "test_id": 42, "reimport": kw.get("reimport")}

    monkeypatch.setattr("src.integrations.defectdojo.DefectDojoClient", _FakeClient)

    r = client.post("/api/findings/e1/defectdojo", json={"promoted_only": False})
    assert r.status_code == 200
    body = r.json()
    assert body["test_id"] == 42 and body["pushed"] >= 1
    assert captured["api_key"] == "SECRET"
    assert captured["kw"]["product_name"]           # derived from engagement name
    assert '"version": "2.1.0"' in captured["sarif"]


def test_defectdojo_push_missing_token_400(client, monkeypatch):
    from types import SimpleNamespace
    from src.api.routes import findings as findings_route
    from src.config import DefectDojoConfig

    cfg = SimpleNamespace(defectdojo=DefectDojoConfig(
        enabled=True, base_url="https://dojo.test", api_key_env="DEFECTDOJO_API_KEY"))
    monkeypatch.setattr(findings_route, "get_config", lambda: cfg)
    monkeypatch.delenv("DEFECTDOJO_API_KEY", raising=False)

    assert client.post("/api/findings/e1/defectdojo", json={}).status_code == 400


def test_defectdojo_push_translates_client_error_to_502(client, monkeypatch):
    from types import SimpleNamespace
    from src.api.routes import findings as findings_route
    from src.config import DefectDojoConfig
    from src.integrations.defectdojo import DefectDojoError

    client.post("/api/findings/e1/collect")
    cfg = SimpleNamespace(defectdojo=DefectDojoConfig(
        enabled=True, base_url="https://dojo.test", api_key_env="DEFECTDOJO_API_KEY"))
    monkeypatch.setattr(findings_route, "get_config", lambda: cfg)
    monkeypatch.setenv("DEFECTDOJO_API_KEY", "SECRET")

    class _BoomClient:
        def __init__(self, *a, **k): ...
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def import_scan(self, *a, **k):
            raise DefectDojoError("DefectDojo returned HTTP 500: boom")

    monkeypatch.setattr("src.integrations.defectdojo.DefectDojoClient", _BoomClient)
    r = client.post("/api/findings/e1/defectdojo", json={})
    assert r.status_code == 502 and "500" in r.json()["detail"]
