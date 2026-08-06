"""Slice 4 — /api/auto/run preview + start endpoints (pre-run authorization gate)."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.database as db
from src.api.routes.auto import router

PENTEST_SCOPE = {
    "domains": ["target.local"], "ips": [], "cidrs": [], "time_window": None,
    "engagement_type": "pentest", "tools": ["whatweb", "nuclei", "sqlmap"],
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES ('e1','Acme',?, 'active','now','now')",
            (json.dumps(PENTEST_SCOPE),),
        )
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_preview_returns_summary(client):
    r = client.post("/api/auto/run/preview", json={"engagement_id": "e1"})
    assert r.status_code == 200
    j = r.json()
    assert j["target"] == "target.local"
    assert j["in_scope"] is True
    assert j["tier_ceiling"] == 2
    assert "exploit" in j["stages"]


def test_preview_404_for_missing_engagement(client):
    r = client.post("/api/auto/run/preview", json={"engagement_id": "nope"})
    assert r.status_code == 404


def test_start_requires_matching_phrase(client):
    r = client.post("/api/auto/run/start",
                    json={"engagement_id": "e1", "authorization_phrase": "wrong"})
    assert r.status_code == 403
    assert "oath" in r.json()["detail"]


def test_start_succeeds_with_correct_phrase(client):
    # The run now requires an operator-approved methodology in addition to the oath.
    import src.methodology as m
    m.save_draft("e1", "## plan")
    m.set_review("e1", True, [])
    m.approve("e1", m.config_hash(PENTEST_SCOPE))

    r = client.post("/api/auto/run/start",
                    json={"engagement_id": "e1", "authorization_phrase": "Hannibal ad portas"})
    assert r.status_code == 200
    j = r.json()
    assert j["run_id"]
    assert j["target"] == "target.local"
    assert j["status"] == "running"


def test_start_refuses_out_of_scope_engagement(client):
    # An engagement with no resolvable target can never be authorized.
    with db.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES ('e2','Empty',?, 'active','now','now')",
            (json.dumps({"domains": [], "ips": [], "engagement_type": "pentest"}),),
        )
    r = client.post("/api/auto/run/start",
                    json={"engagement_id": "e2", "authorization_phrase": "anything"})
    assert r.status_code == 403
    assert "out of scope" in r.json()["detail"]
