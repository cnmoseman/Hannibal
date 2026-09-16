"""ASN scope-expansion API route — engagement lookup + IP seeding + delegate."""
from __future__ import annotations

import json
import sqlite3

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.asn as asn_route
from src.api.routes.asn import router as asn_router


# ── Fake engagement DB ─────────────────────────────────────────────────────
def _install_db(monkeypatch, rows):
    """Patch get_conn to return an in-memory SQLite seeded with the given rows."""
    # check_same_thread=False so async route handlers on the event-loop thread
    # can reuse the same connection created by the test thread.
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE engagements (id TEXT PRIMARY KEY, name TEXT, scope_json TEXT)")
    for r in rows:
        conn.execute("INSERT INTO engagements (id, name, scope_json) VALUES (?,?,?)",
                     (r["id"], r["name"], json.dumps(r["scope"])))

    class _Ctx:
        def __enter__(self_inner): return conn
        def __exit__(self_inner, *a): return False
    monkeypatch.setattr(asn_route, "get_conn", lambda: _Ctx())
    return conn


# ── Stubs for the underlying expander ──────────────────────────────────────
_ASN_TABLE = {
    "8.8.8.1": {"asn": "64500", "org": "ACME Test Labs", "cc": "US"},
    "9.9.9.1": {"asn": "13335", "org": "Cloudflare, Inc.", "cc": "US"},
}
_PFX_TABLE = {"64500": ["8.8.8.0/24", "8.8.9.0/24"]}


async def _resolve(ip): return _ASN_TABLE.get(ip, {})
async def _prefixes(asn): return _PFX_TABLE.get(str(asn), [])


@pytest.fixture(autouse=True)
def _patch_expander(monkeypatch):
    """Every test in this file uses the same offline IP/ASN/prefix stubs."""
    import src.osint.asn_expand as X
    monkeypatch.setattr(X, "_default_resolve", _resolve)
    monkeypatch.setattr(X, "_default_prefixes", _prefixes)


def _client():
    app = FastAPI()
    app.include_router(asn_router)
    return TestClient(app)


# ── Tests ──────────────────────────────────────────────────────────────────
def test_expand_scope_returns_candidates_from_engagement_ips(monkeypatch):
    _install_db(monkeypatch, [{
        "id": "e1", "name": "ACME Test 2026",
        "scope": {"ips": ["8.8.8.1"], "cidrs": [], "domains": []},
    }])
    r = _client().post("/api/asn/expand-scope", json={"engagement_id": "e1"})
    assert r.status_code == 200
    body = r.json()
    # Engagement name seeds the keywords → "acme"/"test"; ACME AS is expanded.
    assert body["seed_ips"] == ["8.8.8.1"]
    assert [c["cidr"] for c in body["candidates"]] == ["8.8.8.0/24", "8.8.9.0/24"]
    assert all(c["asn"] == "64500" for c in body["candidates"])


def test_extra_ips_are_folded_in(monkeypatch):
    _install_db(monkeypatch, [{
        "id": "e1", "name": "Prod Only",
        "scope": {"ips": [], "cidrs": [], "domains": []},
    }])
    r = _client().post("/api/asn/expand-scope",
                       json={"engagement_id": "e1", "extra_ips": ["8.8.8.1"],
                             "keywords": ["acme"]})
    assert r.status_code == 200
    body = r.json()
    assert "8.8.8.1" in body["seed_ips"]
    assert [c["cidr"] for c in body["candidates"]] == ["8.8.8.0/24", "8.8.9.0/24"]


def test_cdn_asn_is_never_returned_as_candidate(monkeypatch):
    _install_db(monkeypatch, [{
        "id": "e1", "name": "test-only",
        "scope": {"ips": ["9.9.9.1"], "cidrs": [], "domains": []},
    }])
    r = _client().post("/api/asn/expand-scope", json={"engagement_id": "e1"})
    assert r.status_code == 200
    body = r.json()
    assert body["candidates"] == []
    assert [s["asn"] for s in body["skipped_cdn"]] == ["13335"]


def test_private_ips_are_ignored(monkeypatch):
    _install_db(monkeypatch, [{
        "id": "e1", "name": "acme",
        "scope": {"ips": ["10.0.0.5", "192.168.1.1"], "cidrs": ["172.16.0.0/24"]},
    }])
    r = _client().post("/api/asn/expand-scope", json={"engagement_id": "e1"})
    assert r.status_code == 200
    assert r.json()["seed_ips"] == []


def test_cidr_uses_network_address_as_seed(monkeypatch):
    _install_db(monkeypatch, [{
        "id": "e1", "name": "acme",
        "scope": {"ips": [], "cidrs": ["8.8.8.0/29"], "domains": []},
    }])
    r = _client().post("/api/asn/expand-scope", json={"engagement_id": "e1"})
    assert r.status_code == 200
    assert r.json()["seed_ips"] == ["8.8.8.0"]


def test_unknown_engagement_returns_404(monkeypatch):
    _install_db(monkeypatch, [])
    r = _client().post("/api/asn/expand-scope", json={"engagement_id": "missing"})
    assert r.status_code == 404


def test_explicit_empty_keywords_expands_all_non_cdn(monkeypatch):
    _install_db(monkeypatch, [{
        "id": "e1", "name": "engagement-without-useful-name",
        "scope": {"ips": ["8.8.8.1"], "cidrs": [], "domains": []},
    }])
    r = _client().post("/api/asn/expand-scope",
                       json={"engagement_id": "e1", "keywords": []})
    assert r.status_code == 200
    body = r.json()
    # Empty keywords => no filter => ACME AS expanded even without a name match.
    assert [c["cidr"] for c in body["candidates"]] == ["8.8.8.0/24", "8.8.9.0/24"]
