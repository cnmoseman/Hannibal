"""The per-host scan-commands endpoint: returns pre-filled templates for a real funnel node,
404s an unknown node, and the literal path isn't shadowed by the /{action} catch-all."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import active_funnel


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
    client = TestClient(app)
    client.post("/api/active-funnel/e1/seed")
    return client


def test_scan_commands_returns_generics(client):
    r = client.get("/api/active-funnel/e1/node/www.acme.com/scan-commands")
    assert r.status_code == 200
    body = r.json()
    assert body["host"] == "www.acme.com"
    ids = [c["id"] for c in body["commands"]]
    for expected in ("nuclei", "ffuf", "feroxbuster", "nikto", "nmap"):
        assert expected in ids
    for c in body["commands"]:
        assert c["command"].strip() and c["tool"]


def test_scan_commands_reflects_edited_tech(client):
    # Operator marks it WordPress → a tech-based bonus row appears and nuclei tags include wp.
    client.post("/api/active-funnel/e1/node/www.acme.com/fields",
                json={"technologies": ["WordPress"]})
    body = client.get("/api/active-funnel/e1/node/www.acme.com/scan-commands").json()
    nuclei = next(c for c in body["commands"] if c["id"] == "nuclei")
    assert "wordpress" in nuclei["command"]
    assert any(c["id"] == "tech" for c in body["commands"])


def test_scan_commands_unknown_node_404(client):
    r = client.get("/api/active-funnel/e1/node/nope.acme.com/scan-commands")
    assert r.status_code == 404


def test_literal_path_not_shadowed_by_action_catchall(client):
    # /scan-commands must resolve to its own handler, not the /{action} route (which 400s).
    r = client.get("/api/active-funnel/e1/node/www.acme.com/scan-commands")
    assert r.status_code == 200
    assert "commands" in r.json()
