"""ASN scope-expansion API — the two operator-gated routes on the active-funnel router:
POST /{id}/asn-expand (read-only candidate review) and POST /{id}/scope-candidates (the
single scope-mutation path). The live ASN expander is monkeypatched to a capturing fake so
these stay fully offline; the scope round-trips go through the canonical parse_scope gate."""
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


def _seed_nodes(eid: str, hosts=(), ips=(), host_ips=None) -> None:
    """Persist a funnel: bare hosts, IP nodes, and resolved host nodes carrying data['ip']."""
    from src.osint.active_funnel import Funnel
    from src.osint.active_funnel.store import save_funnel
    with database.get_conn() as c:
        f = Funnel(eid)
        f.seed(list(hosts), list(ips))
        for h, ip in (host_ips or {}).items():
            f.seed([h], [])
            f.nodes[h].data["ip"] = ip
        save_funnel(f, conn=c)


def _capture_expander(monkeypatch, candidates=None):
    """Replace the live expander with a fake that records the IPs + keywords it was called with."""
    box: dict = {}

    async def _fake(ips, keywords=("test",)):
        box["ips"] = list(ips)
        box["keywords"] = list(keywords)
        return {"asns": [], "candidates": candidates if candidates is not None else
                [{"cidr": "1.2.3.0/24", "asn": "64500", "org": "ACME Test", "matched_keyword": "test"}],
                "skipped_cdn": [], "unmatched": [], "keywords": list(keywords)}

    monkeypatch.setattr("src.api.routes.active_funnel.expand_scope_from_ips", _fake)
    return box


# ── asn-expand (read-only) ─────────────────────────────────────────────────────

def test_asn_expand_gathers_ips_from_funnel_and_scope(client, monkeypatch):
    box = _capture_expander(monkeypatch)
    _mk_engagement("e1", "ACME", {"ips": ["9.9.9.9", "192.168.1.1"]})
    # An IP node (public) + a private IP node + two resolved host nodes (one duplicating an IP).
    _seed_nodes("e1", ips=["1.2.3.4", "10.0.0.1"],
                host_ips={"resolved.acme.com": "5.6.7.8", "dup.acme.com": "1.2.3.4"})

    r = client.post("/api/active-funnel/e1/asn-expand", json={"keywords": ["acme"]})
    assert r.status_code == 200
    # UNION of node IPs + scope IPs, deduped, private/reserved dropped.
    assert set(box["ips"]) == {"1.2.3.4", "5.6.7.8", "9.9.9.9"}
    assert len(box["ips"]) == 3                     # 1.2.3.4 deduped despite two sources
    assert "10.0.0.1" not in box["ips"] and "192.168.1.1" not in box["ips"]
    body = r.json()
    assert body["candidates"][0]["cidr"] == "1.2.3.0/24"
    assert body["known_ips"] and "existing_cidrs" in body and "existing_deny" in body


def test_asn_expand_derives_keywords_from_name_when_none_given(client, monkeypatch):
    box = _capture_expander(monkeypatch)
    _mk_engagement("e1", "ACME Test", {"ips": ["1.2.3.4"]})
    _seed_nodes("e1", ips=["1.2.3.4"])

    r = client.post("/api/active-funnel/e1/asn-expand", json={})   # no keywords → derive
    assert r.status_code == 200
    assert "acme" in box["keywords"] and "test" in box["keywords"]
    assert r.json()["candidates"]


def test_asn_expand_400_when_no_keywords_derivable_and_none_given(client, monkeypatch):
    _capture_expander(monkeypatch)
    _mk_engagement("e1", "", {"ips": ["1.2.3.4"]})   # empty name, no scope domains
    _seed_nodes("e1", ips=["1.2.3.4"])

    r = client.post("/api/active-funnel/e1/asn-expand", json={})
    assert r.status_code == 400
    assert "keyword" in r.json()["detail"].lower()


def test_asn_expand_400_when_no_known_public_ips(client, monkeypatch):
    _capture_expander(monkeypatch)
    _mk_engagement("e1", "ACME", {"domains": ["acme.com"]})   # domains only, no IPs
    _seed_nodes("e1", hosts=["www.acme.com"])                 # a host with no resolved IP

    r = client.post("/api/active-funnel/e1/asn-expand", json={"keywords": ["acme"]})
    assert r.status_code == 400
    assert "known public ip" in r.json()["detail"].lower()


def test_asn_expand_only_ips_override_filters_private(client, monkeypatch):
    box = _capture_expander(monkeypatch)
    _mk_engagement("e1", "ACME", {})
    _seed_nodes("e1", ips=["8.8.8.8"])               # a funnel IP that should be IGNORED

    r = client.post("/api/active-funnel/e1/asn-expand",
                    json={"keywords": ["acme"], "only_ips": ["4.4.4.4", "10.0.0.5"]})
    assert r.status_code == 200
    assert box["ips"] == ["4.4.4.4"]                 # only_ips override, private dropped


# ── scope-candidates (the mutation path) ───────────────────────────────────────

def _scope_json(eid: str) -> str:
    with database.get_conn() as c:
        return c.execute("SELECT scope_json FROM engagements WHERE id=?", (eid,)).fetchone()["scope_json"]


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
