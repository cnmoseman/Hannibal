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


def test_empty_scope_fails_closed():
    # FAIL-CLOSED: an unconfigured scope now DENIES everything (was allow-all). This is the
    # load-bearing bug-bounty safety fix — autonomous recon never runs wide open.
    g = ScopeGate.from_engagement("")
    assert not g.enforced
    assert not g.allows("anything.com") and not g.allows("1.2.3.4")


def test_fallback_to_target_domain():
    g = ScopeGate.from_engagement("{}", fallback_target="https://shop.acme.com/")
    assert g.enforced and g.allows("api.shop.acme.com") and not g.allows("other.com")


def test_fallback_to_target_ip_self_authorizes_only_itself():
    # An explicit single IP target self-authorizes itself under an empty scope, but NOT its
    # neighbors (this replaces the old blanket IP-leniency).
    g = ScopeGate.from_engagement("{}", fallback_target="203.0.113.7")
    assert g.enforced
    assert g.allows("203.0.113.7")
    assert not g.allows("203.0.113.8")               # neighbor is NOT authorized


def test_arbitrary_ip_denied_under_domain_only_scope():
    # A domain-only scope no longer admits an arbitrary out-of-scope IP (the old IP-lenient
    # branch is gone); the deny-list still wins over anything it lists.
    g = ScopeGate.from_engagement({"domains": ["acme.com"], "deny": ["9.9.9.0/24"],
                                   "resolve_dns_expansion": False})
    assert not g.allows("5.5.5.5")                   # arbitrary IP no longer rides in
    assert not g.allows("9.9.9.9")                   # denied network wins
    assert g.allows("app.acme.com")                  # in-scope host still allowed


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
