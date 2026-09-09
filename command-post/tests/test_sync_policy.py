"""Engagement sync policy (LEAD WINS) + the /v1/whoami trust probe. MemoryStore twin
methods plus the three endpoints through the FastAPI test client with a stubbed mTLS
operator identity (forwarded X-SSL-Client-* headers, exactly like test_assignments).

  POST /admin/engagements/{id}/sync-policy   (require_lead)  — lead sets 'auto'|'manual'
  GET  /admin/engagements/{id}/sync-policy   (require_lead)  — dashboard read
  GET  /v1/sync-policy                       (_operator)     — operator reads effective mode
  GET  /v1/whoami                            (trust ladder)  — identity probe for test_connection
"""

from __future__ import annotations

import importlib

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "bbcc", "x-ssl-client-s-dn": "CN=operator:bob"}
_EVE = {"x-ssl-client-fingerprint": "zzzz", "x-ssl-client-s-dn": "CN=operator:eve"}
_LEAD = ("lead-user", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-1")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


# ── MemoryStore methods (the store contract both twins implement) ─────────────

def test_store_set_get_roundtrip_and_default():
    from command_post.app import MemoryStore
    s = MemoryStore()
    # unset -> None (the endpoints default it to 'auto')
    assert s.get_engagement_sync_policy("eng-1") is None
    p = s.set_engagement_sync_policy("eng-1", "manual", set_by="lead-user")
    assert p["engagement_id"] == "eng-1" and p["operator_id"] == ""
    assert p["mode"] == "manual" and p["set_by"] == "lead-user"
    assert p["updated_at"]                       # stamped
    got = s.get_engagement_sync_policy("eng-1")
    assert got["mode"] == "manual" and got["set_by"] == "lead-user"


def test_store_upsert_is_idempotent_overwrite():
    from command_post.app import MemoryStore
    s = MemoryStore()
    s.set_engagement_sync_policy("eng-1", "auto", set_by="a")
    s.set_engagement_sync_policy("eng-1", "manual", set_by="b")
    got = s.get_engagement_sync_policy("eng-1")
    assert got["mode"] == "manual" and got["set_by"] == "b"
    assert len(s.list_engagement_sync_policies()) == 1   # one row per (eng, operator)


def test_store_resolution_prefers_operator_row_then_engagement_wide():
    from command_post.app import MemoryStore
    s = MemoryStore()
    s.set_engagement_sync_policy("eng-1", "auto")                       # engagement-wide
    # no per-operator row -> falls back to engagement-wide
    assert s.get_engagement_sync_policy("eng-1", operator_id="alice")["mode"] == "auto"
    # a per-operator override wins for that operator only (schema allows it; no UI yet)
    s.set_engagement_sync_policy("eng-1", "manual", operator_id="alice")
    assert s.get_engagement_sync_policy("eng-1", operator_id="alice")["mode"] == "manual"
    assert s.get_engagement_sync_policy("eng-1", operator_id="bob")["mode"] == "auto"
    assert s.get_engagement_sync_policy("eng-1")["mode"] == "auto"      # engagement-wide unchanged


# ── POST /admin/engagements/{id}/sync-policy (require_lead) ────────────────────

def test_lead_sets_mode_and_operator_reads_it(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/admin/engagements/eng-1/sync-policy", json={"mode": "manual"}, auth=_LEAD)
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["mode"] == "manual" and p["set_by"] == "lead-user" and p["operator_id"] == ""
    # the enrolled operator sees the lead's mode over mTLS
    got = c.get("/v1/sync-policy", params={"engagement_id": "eng-1"}, headers=_ALICE)
    assert got.status_code == 200
    body = got.json()
    assert body["engagement_id"] == "eng-1" and body["mode"] == "manual"
    assert body["set_by"] == "lead-user"


def test_operator_default_auto_when_unset(monkeypatch):
    c = _client(monkeypatch)
    got = c.get("/v1/sync-policy", params={"engagement_id": "eng-1"}, headers=_ALICE)
    assert got.status_code == 200
    body = got.json()
    assert body["mode"] == "auto" and body["set_by"] == "" and body["updated_at"] is None


def test_set_requires_lead_and_validates_mode(monkeypatch):
    c = _client(monkeypatch)
    # no auth -> 401
    assert c.post("/admin/engagements/eng-1/sync-policy",
                  json={"mode": "auto"}).status_code == 401
    # bad mode -> 400 (membership check like _PRIORITIES/_TARGET_TYPES)
    assert c.post("/admin/engagements/eng-1/sync-policy",
                  json={"mode": "banana"}, auth=_LEAD).status_code == 400
    # missing mode -> 400
    assert c.post("/admin/engagements/eng-1/sync-policy",
                  json={}, auth=_LEAD).status_code == 400


def test_admin_read_reflects_and_defaults(monkeypatch):
    c = _client(monkeypatch)
    # unset -> auto default for the dashboard control
    r0 = c.get("/admin/engagements/eng-1/sync-policy", auth=_LEAD)
    assert r0.status_code == 200 and r0.json()["mode"] == "auto"
    assert r0.json()["updated_at"] is None
    c.post("/admin/engagements/eng-1/sync-policy", json={"mode": "manual"}, auth=_LEAD)
    r1 = c.get("/admin/engagements/eng-1/sync-policy", auth=_LEAD)
    assert r1.json()["mode"] == "manual" and r1.json()["set_by"] == "lead-user"
    assert c.get("/admin/engagements/eng-1/sync-policy").status_code == 401   # lead-only


def test_operator_read_gated_by_trust_and_enrollment(monkeypatch):
    c = _client(monkeypatch)
    # no cert / untrusted fp -> 403
    assert c.get("/v1/sync-policy", params={"engagement_id": "eng-1"}).status_code == 403
    assert c.get("/v1/sync-policy", params={"engagement_id": "eng-1"},
                 headers=_EVE).status_code == 403
    # trusted but not enrolled in this engagement -> 403
    assert c.get("/v1/sync-policy", params={"engagement_id": "eng-9"},
                 headers=_ALICE).status_code == 403
    # engagement_id required
    assert c.get("/v1/sync-policy", headers=_ALICE).status_code == 400


# ── GET /v1/whoami (the trust-exercising identity probe) ──────────────────────

def test_whoami_200_for_trusted_identity(monkeypatch):
    c = _client(monkeypatch)
    r = c.get("/v1/whoami", headers=_ALICE)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["operator_id"] == "alice"
    assert body["fingerprint"] == "aabb"
    assert body["enrollments"] == ["eng-1"]


def test_whoami_403_for_untrusted_fingerprint(monkeypatch):
    c = _client(monkeypatch)
    # a CA-signed-but-untrusted / unenrolled cert must FAIL here — the whole point of the fix.
    r = c.get("/v1/whoami", headers=_EVE)
    assert r.status_code == 403
    assert r.json()["detail"] == "untrusted client certificate"
    # no cert at all -> also 403
    assert c.get("/v1/whoami").status_code == 403
