"""Loopback-gated HC routes for the Team Findings pull: POST /pull-findings, GET
/team-findings, GET /pull-status. All three are _require_local — sensitive cross-operator
data — and must 403 a non-loopback peer and serve a clean payload on loopback.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from src import database, team_findings_store
from src.main import create_app


def test_routes_reject_remote_peer():
    # TestClient's default host is non-loopback -> 403 on every team-findings route.
    c = TestClient(create_app())
    assert c.post("/api/team-server/pull-findings", json={"engagement_id": "e1"}).status_code == 403
    assert c.get("/api/team-server/team-findings", params={"engagement_id": "e1"}).status_code == 403
    assert c.get("/api/team-server/pull-status", params={"engagement_id": "e1"}).status_code == 403


def test_team_findings_route_returns_mirror(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    team_findings_store.replace_engagement("e1", [
        {"fingerprint": "a", "severity": "high", "title": "t", "asset": "h1",
         "reported_by": ["alice"], "data_json": "{}"}])
    c = TestClient(create_app(), client=("127.0.0.1", 5))
    r = c.get("/api/team-server/team-findings", params={"engagement_id": "e1"})
    assert r.status_code == 200
    body = r.json()
    assert [f["fingerprint"] for f in body["findings"]] == ["a"]
    assert body["findings"][0]["reported_by"] == ["alice"]


def test_team_findings_route_hides_withdrawn_by_default(tmp_path):
    # Invariant 4 end-to-end over the HTTP route: withdrawn teammate findings are hidden by
    # default and only returned (marked) when include_withdrawn=true.
    database.init_db(str(tmp_path / "t.db"))
    team_findings_store.replace_engagement("e1", [
        {"fingerprint": "live", "severity": "high", "title": "t", "asset": "h1",
         "reported_by": ["alice"], "data_json": "{}"},
        {"fingerprint": "gone", "severity": "high", "title": "stale", "asset": "h2",
         "reported_by": ["alice"], "withdrawn": True, "withdrawn_reason": "false_positive",
         "data_json": "{}"},
    ])
    c = TestClient(create_app(), client=("127.0.0.1", 5))
    default = c.get("/api/team-server/team-findings", params={"engagement_id": "e1"}).json()
    assert [f["fingerprint"] for f in default["findings"]] == ["live"]
    full = c.get("/api/team-server/team-findings",
                 params={"engagement_id": "e1", "include_withdrawn": "true"}).json()
    by_fp = {f["fingerprint"]: f for f in full["findings"]}
    assert set(by_fp) == {"live", "gone"} and by_fp["gone"]["withdrawn"] is True


def test_pull_status_null_until_pulled(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    c = TestClient(create_app(), client=("127.0.0.1", 5))
    r = c.get("/api/team-server/pull-status", params={"engagement_id": "never"})
    assert r.status_code == 200 and r.json()["pull"] is None


def test_pull_findings_without_config_returns_clean_payload(tmp_path):
    # No CP configured -> the never-raises driver returns ok=false + a message, as a 200 payload
    # (not a 500), exactly like POST /push.
    database.init_db(str(tmp_path / "t.db"))
    c = TestClient(create_app(), client=("127.0.0.1", 5))
    r = c.post("/api/team-server/pull-findings", json={"engagement_id": "e1"})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False and body["message"]


def test_pull_findings_requires_engagement_id(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    c = TestClient(create_app(), client=("127.0.0.1", 5))
    assert c.post("/api/team-server/pull-findings", json={"engagement_id": ""}).status_code == 400
