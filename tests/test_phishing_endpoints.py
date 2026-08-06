"""/api/phishing — launch + sync endpoints (authorization-gated, GoPhish injected)."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.database as db
from src.integrations import gophish


class _FakeClient:
    def create_campaign(self, spec):
        return {"id": 42, **spec}

    def campaign_summary(self, cid):
        return {"id": cid, "stats": {"total": 50, "sent": 50, "opened": 30,
                                     "clicked": 10, "submitted_data": 2, "email_reported": 4}}


def _scope(engagement_type, phishing):
    return {"domains": ["acme.test"], "ips": [], "cidrs": [],
            "engagement_type": engagement_type, "phishing": phishing}


_AUTHORIZED = {"authorized": True, "sow_reference": "SOW-1",
               "authorized_by": "Client CISO", "roe_document": "roe.pdf", "campaigns": []}


@pytest.fixture
def client(tmp_path, monkeypatch):
    db.init_db(str(tmp_path / "t.db"))
    # Inject a fake GoPhish client so no live server is needed.
    monkeypatch.setattr(gophish, "client_from_config", lambda: _FakeClient())
    from src.api.routes.phishing import router
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _seed(engagement_type, phishing):
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme',?, 'active','now','now')",
                  (json.dumps(_scope(engagement_type, phishing)),))


def test_launch_blocked_on_vuln_assessment(client):
    _seed("vuln_assessment", _AUTHORIZED)
    r = client.post("/api/phishing/e1/campaign", json={"name": "c1"})
    assert r.status_code == 403
    assert "pentest or red_team" in r.json()["detail"]
    # Nothing was recorded on the engagement.
    _, scope = _read_scope()
    assert (scope.get("phishing") or {}).get("campaigns") == []


def test_launch_records_campaign_on_authorized_pentest(client):
    _seed("pentest", _AUTHORIZED)
    r = client.post("/api/phishing/e1/campaign", json={"name": "Q3 sim"})
    assert r.status_code == 200
    body = r.json()
    assert body["gophish_id"] == 42
    assert body["status"] == "launched"
    _, scope = _read_scope()
    assert scope["phishing"]["campaigns"][0]["name"] == "Q3 sim"


def test_sync_updates_metrics(client):
    _seed("pentest", {**_AUTHORIZED,
                      "campaigns": [{"id": "x", "name": "c1", "gophish_id": 42, "metrics": {}}]})
    r = client.post("/api/phishing/e1/sync", json={})
    assert r.status_code == 200
    assert r.json()["synced"] == 1
    _, scope = _read_scope()
    assert scope["phishing"]["campaigns"][0]["metrics"]["clicked"] == 10
    assert scope["phishing"]["campaigns"][0]["metrics"]["reported"] == 4


def test_launch_404_for_missing_engagement(client):
    r = client.post("/api/phishing/nope/campaign", json={"name": "c1"})
    assert r.status_code == 404


def _read_scope():
    with db.get_conn() as c:
        row = dict(c.execute("SELECT * FROM engagements WHERE id='e1'").fetchone())
    return row, json.loads(row["scope_json"])
