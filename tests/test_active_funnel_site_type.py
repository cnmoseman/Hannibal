"""Operator site-type override — manual label persists, nudges Priority through
the EASM model, and clears cleanly. Fixes the 'AI miscategorized the screenshot'
case by letting the operator set the truth."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import active_funnel
from src.osint.active_funnel.scoring import score_node


@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
        events = [{"check": "cert_transparency", "data": {"subdomains": ["www.acme.com"]}}]
        c.execute("INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, started_at) "
                  "VALUES ('e1','acme.com','passive','complete',?, 'now')", (json.dumps(events),))
    app = FastAPI()
    app.include_router(active_funnel.router)
    return TestClient(app)


# ── pure scoring: a curated type raises the score; free text does not ──────────

def test_admin_panel_type_nudges_score_up():
    base, _ = score_node("www.acme.com", {})
    bumped, breakdown = score_node("www.acme.com", {"operator_type": "Admin Panel"})
    assert bumped > base
    assert any(b["key"] == "admin_tools" for b in breakdown)


def test_case_insensitive_and_freetext_is_label_only():
    lower, _ = score_node("www.acme.com", {"operator_type": "admin panel"})
    upper, _ = score_node("www.acme.com", {"operator_type": "Admin Panel"})
    assert lower == upper                                 # match ignores case
    base, _ = score_node("www.acme.com", {})
    custom, _ = score_node("www.acme.com", {"operator_type": "customer support portal"})
    assert custom == base                                 # off-list → no signal


# ── API: set, re-score, and clear ─────────────────────────────────────────────

def test_set_site_type_persists_and_rescores(client):
    client.post("/api/active-funnel/e1/seed")
    r = client.post("/api/active-funnel/e1/node/www.acme.com/site-type",
                    json={"site_type": "Admin Panel"})
    assert r.status_code == 200
    body = r.json()
    assert body["operator_type"] == "Admin Panel"
    assert body["score"] > 0
    assert any(b["key"] == "admin_tools" for b in body.get("score_breakdown", []))

    # Survives a reload from the DB.
    state = client.get("/api/active-funnel/e1").json()
    node = next(n for n in state["nodes"] if n["value"] == "www.acme.com")
    assert node["operator_type"] == "Admin Panel"


def test_clear_site_type(client):
    client.post("/api/active-funnel/e1/seed")
    client.post("/api/active-funnel/e1/node/www.acme.com/site-type", json={"site_type": "API / Service"})
    r = client.post("/api/active-funnel/e1/node/www.acme.com/site-type", json={"site_type": ""})
    assert "operator_type" not in r.json()


def test_site_type_route_not_shadowed_by_action_route(client):
    """The literal /site-type path must win over the /{action} catch-all."""
    client.post("/api/active-funnel/e1/seed")
    r = client.post("/api/active-funnel/e1/node/www.acme.com/site-type",
                    json={"site_type": "Login Portal"})
    assert r.status_code == 200 and r.json()["operator_type"] == "Login Portal"
