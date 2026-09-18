"""ASN scope-candidates API — the single scope-mutation route on the active-funnel router:
POST /{id}/scope-candidates. Scope round-trips go through the canonical parse_scope gate.
(The read-only asn-expand review route was retired; candidate review now lives at
POST /api/asn/expand-scope, covered by tests/test_asn_route.py.)"""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import active_funnel
from src.safeguards.scope_gate import parse_scope


@pytest.fixture
def client(tmp_path):
    # Fresh on-disk DB so get_conn() (module-global path) works across requests.
    db = tmp_path / "t.db"
    database.init_db(str(db))
    app = FastAPI()
    app.include_router(active_funnel.router)
    return TestClient(app)


def _mk_engagement(eid: str, name: str, scope: dict) -> None:
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES (?,?,?,'active','now','now')", (eid, name, json.dumps(scope)))


def _scope_json(eid: str) -> str:
    with database.get_conn() as c:
        return c.execute("SELECT scope_json FROM engagements WHERE id=?", (eid,)).fetchone()["scope_json"]


# ── scope-candidates (the mutation path) ───────────────────────────────────────

def test_apply_scope_candidates_adds_cidrs(client):
    _mk_engagement("e1", "ACME", {"domains": ["acme.com"]})
    r = client.post("/api/active-funnel/e1/scope-candidates", json={"add": ["1.2.3.0/24"]})
    assert r.status_code == 200
    scope = parse_scope(_scope_json("e1"))
    assert any(str(c) == "1.2.3.0/24" for c in scope.cidrs)
    assert scope.allows("1.2.3.5") is True


def test_apply_scope_candidates_denies_cidrs(client):
    _mk_engagement("e1", "ACME", {"cidrs": ["1.2.0.0/16"]})
    r = client.post("/api/active-funnel/e1/scope-candidates", json={"deny": ["1.2.3.0/24"]})
    assert r.status_code == 200
    scope = parse_scope(_scope_json("e1"))
    assert any(str(c) == "1.2.3.0/24" for c in scope.deny_cidrs)
    assert scope.allows("1.2.3.5") is False          # deny wins over the /16
    assert scope.allows("1.2.5.5") is True            # still in-scope elsewhere in the /16


def test_apply_scope_candidates_rejects_invalid_cidr(client):
    _mk_engagement("e1", "ACME", {"domains": ["acme.com"]})
    r = client.post("/api/active-funnel/e1/scope-candidates", json={"add": ["not-a-cidr"]})
    assert r.status_code == 400
    assert "invalid" in r.json()["detail"].lower()


def test_apply_scope_candidates_idempotent(client):
    _mk_engagement("e1", "ACME", {"domains": ["acme.com"]})
    client.post("/api/active-funnel/e1/scope-candidates", json={"add": ["1.2.3.0/24"]})
    client.post("/api/active-funnel/e1/scope-candidates", json={"add": ["1.2.3.0/24"]})
    data = json.loads(_scope_json("e1"))
    assert data["cidrs"].count("1.2.3.0/24") == 1     # no duplicate on re-apply
