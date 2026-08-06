"""Slice 6 — scope gate (domains/CIDRs/deny) + scope-enforced seeding."""
from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.api.routes import active_funnel
from src.osint.active_funnel.scope import ScopeGate


# ── scope gate ────────────────────────────────────────────────────────────────

def test_domain_suffix_scope():
    g = ScopeGate.from_engagement({"in_scope": ["acme.com"]})
    assert g.enforced
    assert g.allows("www.acme.com") and g.allows("acme.com")
    assert not g.allows("evil.com") and not g.allows("notacme.com")


def test_deny_list_wins():
    g = ScopeGate.from_engagement({"domains": ["acme.com"], "exclude": ["legacy.acme.com"]})
    assert g.allows("app.acme.com")
    assert not g.allows("legacy.acme.com")          # carve-out beats the in-scope suffix


def test_cidr_scope_for_ips():
    g = ScopeGate.from_engagement({"cidrs": ["10.0.0.0/24"], "domains": ["acme.com"]})
    assert g.allows("10.0.0.5")
    assert not g.allows("10.0.1.5")                 # outside the /24


def test_empty_scope_is_allow_all():
    g = ScopeGate.from_engagement("")
    assert not g.enforced
    assert g.allows("anything.com") and g.allows("1.2.3.4")


def test_fallback_to_target_domain():
    g = ScopeGate.from_engagement("{}", fallback_target="https://shop.acme.com/")
    assert g.enforced and g.allows("api.shop.acme.com") and not g.allows("other.com")


def test_ip_lenient_without_cidrs_but_deny_still_applies():
    g = ScopeGate.from_engagement({"domains": ["acme.com"], "deny": ["9.9.9.0/24"]})
    assert g.allows("5.5.5.5")                       # no cidrs → IPs lenient
    assert not g.allows("9.9.9.9")                   # denied network wins


# ── scope-enforced seeding via the API ────────────────────────────────────────

@pytest.fixture
def client(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t',?,'active','now','now')", (json.dumps({"in_scope": ["acme.com"]}),))
        events = [{"data": {"subdomains": ["www.acme.com", "evil.com"], "hosts": [{"host": "api.acme.com"}]}}]
        c.execute("INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, started_at) "
                  "VALUES ('e1','acme.com','passive','complete',?, 'now')", (json.dumps(events),))
    app = FastAPI()
    app.include_router(active_funnel.router)
    return TestClient(app)


def test_seed_excludes_out_of_scope(client):
    r = client.post("/api/active-funnel/e1/seed")
    j = r.json()
    assert j["scope_enforced"] is True
    assert j["out_of_scope"] == 1                    # evil.com excluded
    elim = [n for n in j["nodes"] if not n["alive"]]
    assert [n["value"] for n in elim] == ["evil.com"]
    assert elim[0]["eliminated_reason"] == "out of scope"
    alive = {n["value"] for n in j["nodes"] if n["alive"]}
    assert alive == {"www.acme.com", "api.acme.com"}
