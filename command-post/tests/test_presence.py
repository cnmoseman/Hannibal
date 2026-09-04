"""ITEM 9 — operator presence: the pure classify() boundaries + the endpoints.

classify()/annotate()/roster_presence() are pure (no fixtures, like test_migrations). The
endpoint tests drive /v1/beacon, /v1/presence, /admin/presence over TestClient with faked mTLS
headers, injecting freshness via classify()'s time window rather than real sleeps.
"""

from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone

import pytest

from core import presence as P


def _now() -> datetime:
    return datetime(2026, 9, 4, 12, 0, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


# ── pure classify() boundaries ────────────────────────────────────────────────

def test_classify_online_idle_stale_windows():
    now = _now()
    assert P.classify(_iso(now - timedelta(seconds=10)), now) == "online"
    assert P.classify(_iso(now - timedelta(seconds=120)), now) == "online"   # online edge inclusive
    assert P.classify(_iso(now - timedelta(seconds=121)), now) == "idle"
    assert P.classify(_iso(now - timedelta(seconds=600)), now) == "idle"     # idle edge inclusive
    assert P.classify(_iso(now - timedelta(seconds=601)), now) == "stale"


def test_classify_blank_or_unparseable_is_stale():
    now = _now()
    assert P.classify("", now) == "stale"
    assert P.classify("not-a-timestamp", now) == "stale"
    assert P.classify(None, now) == "stale"  # type: ignore[arg-type]


def test_classify_future_last_seen_reads_online():
    now = _now()
    assert P.classify(_iso(now + timedelta(seconds=30)), now) == "online"


def test_classify_accepts_iso_now_string():
    now = _now()
    assert P.classify(_iso(now - timedelta(seconds=5)), _iso(now)) == "online"


def test_annotate_collapses_per_operator_freshest():
    now = _now()
    rows = [
        {"operator_id": "alice", "engagement_id": "e1", "last_seen": _iso(now - timedelta(seconds=800))},
        {"operator_id": "alice", "engagement_id": "e2", "last_seen": _iso(now - timedelta(seconds=5))},
    ]
    out = P.annotate(rows, now)
    assert len(out) == 1
    assert out[0]["operator_id"] == "alice" and out[0]["state"] == "online"


def test_roster_presence_marks_never_seen():
    now = _now()
    roster = [{"id": "alice", "status": "active", "engagements": ["e1"]},
              {"id": "bob", "status": "active", "engagements": ["e1"]}]
    rows = [{"operator_id": "alice", "engagement_id": "e1", "last_seen": _iso(now)}]
    out = {r["operator_id"]: r for r in P.roster_presence(roster, rows, now)}
    assert out["alice"]["state"] == "online"
    assert out["bob"]["state"] == "never"


# ── endpoints ─────────────────────────────────────────────────────────────────
pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "bbcc", "x-ssl-client-s-dn": "CN=operator:bob"}
_EVE = {"x-ssl-client-fingerprint": "zzzz", "x-ssl-client-s-dn": "CN=operator:eve"}
_LEAD = ("lead-user", "lead-pw")


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,bbcc")  # alice + bob trusted
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,carol:eng-1")  # bob trusted but NOT enrolled
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    monkeypatch.setenv("COMMAND_POST_LEAD_USER", "lead-user")
    monkeypatch.setenv("COMMAND_POST_LEAD_PASS", "lead-pw")
    return TestClient(importlib.import_module("command_post.app").create_app())


def test_beacon_requires_trusted_cert(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/v1/beacon", json={}).status_code == 403          # no cert
    assert c.post("/v1/beacon", headers=_EVE, json={}).status_code == 403  # untrusted fp


def test_beacon_marks_presence_and_v1_presence_shows_online(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/v1/beacon", headers=_ALICE, json={"engagement_id": "eng-1"}).status_code == 200
    r = c.get("/v1/presence", headers=_ALICE, params={"engagement_id": "eng-1"})
    assert r.status_code == 200
    ops = {o["operator_id"]: o for o in r.json()["operators"]}
    assert ops["alice"]["state"] == "online"


def test_beacon_without_engagement_is_global(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/v1/beacon", headers=_ALICE, json={}).status_code == 200
    d = c.get("/admin/presence", auth=_LEAD).json()   # no engagement filter -> global rows too
    st = {o["operator_id"]: o["state"] for o in d["operators"]}
    assert st.get("alice") == "online"


def test_v1_presence_enrollment_gated(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/v1/presence", headers=_EVE,
                 params={"engagement_id": "eng-1"}).status_code == 403  # untrusted
    assert c.get("/v1/presence", headers=_BOB,
                 params={"engagement_id": "eng-1"}).status_code == 403  # trusted, not enrolled
    assert c.get("/v1/presence", headers=_ALICE).status_code == 400     # engagement required


def test_admin_presence_requires_lead_and_lists_never_seen(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/admin/presence", params={"engagement_id": "eng-1"}).status_code == 401
    # a plain push marks alice present; carol is enrolled but has never been seen.
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp1", "severity": "high", "title": "x", "asset": "h1", "source": "nuclei"}]})
    d = c.get("/admin/presence", params={"engagement_id": "eng-1"}, auth=_LEAD).json()
    st = {o["operator_id"]: o["state"] for o in d["operators"]}
    assert st.get("alice") == "online"
    assert st.get("carol") == "never"


def test_plain_pull_marks_presence(monkeypatch):
    c = _client(monkeypatch)
    # a pull (shared _operator gate) marks the operator seen, even with no findings.
    assert c.get("/v1/pull", headers=_ALICE, params={"engagement_id": "eng-1"}).status_code == 200
    d = c.get("/admin/presence", params={"engagement_id": "eng-1"}, auth=_LEAD).json()
    st = {o["operator_id"]: o["state"] for o in d["operators"]}
    assert st.get("alice") == "online"
