"""Area-F concurrency / availability fixes.

M10 — the management audit chain (audit_chain, app-assigned seq) gets a cross-worker
      advisory lock (like the per-operator chain), so >1 worker can't collide on the PK.
M12 — the push aggregates read-modify-write gets a per-engagement advisory lock so
      concurrent same-fingerprint pushes can't tear last_seen against data/data_operator.
M9  — the idempotency ledger key is namespaced by (operator, engagement) so a client
      Idempotency-Key can't address another operator/engagement's cached result.
L1  — an app-level body-size cap (413) plus per-batch item caps (413) / list validation (400).

The db-level lock tests drive a fake pool (no Postgres); the handler tests run over
TestClient + MemoryStore. Live multi-worker behavior is exercised by the docker e2e.
"""
from __future__ import annotations

import importlib
import json
from contextlib import contextmanager

import pytest

from command_post.db import (
    _ADVISORY_NS, _ADVISORY_NS_MGMT, _ADVISORY_NS_PUSH,
    _advisory_keys, _engagement_advisory_key, PgStore,
)

LOCK_SQL = "SELECT pg_advisory_lock(%s::int4, %s::int4)"
UNLOCK_SQL = "SELECT pg_advisory_unlock(%s::int4, %s::int4)"


# --------------------------------------------------------------------------- #
# db-level: management + per-engagement advisory locks (fake pool, no Postgres)
# --------------------------------------------------------------------------- #
class FakeCursor:
    def __init__(self, conn):
        self._conn = conn

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        self._conn.log.append((sql, params))


class FakeConn:
    def __init__(self, log):
        self.log = log
        self.closed = 0

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = 1


class FakePool:
    def __init__(self):
        self.log: list = []
        self.borrows = 0
        self.conns: list = []

    @contextmanager
    def connection(self):
        self.borrows += 1
        c = FakeConn(self.log)
        self.conns.append(c)
        yield c


def _store_with_fake_pool() -> PgStore:
    st = PgStore.__new__(PgStore)   # bypass __init__ (no psycopg / DB needed)
    st._pool = FakePool()
    return st


def test_lock_namespaces_are_all_distinct():
    # A distinct high key per lock class guarantees no crc32 low-key collision can cross classes.
    assert len({_ADVISORY_NS, _ADVISORY_NS_MGMT, _ADVISORY_NS_PUSH}) == 3


def test_management_lock_acquires_then_releases_on_one_connection():
    st = _store_with_fake_pool()
    with st.management_advisory_lock():
        assert st._pool.log == [(LOCK_SQL, (_ADVISORY_NS_MGMT, 0))]   # held, not yet released
    assert st._pool.log == [(LOCK_SQL, (_ADVISORY_NS_MGMT, 0)),
                            (UNLOCK_SQL, (_ADVISORY_NS_MGMT, 0))]
    assert st._pool.borrows == 1   # lock + unlock share the one held connection


def test_management_lock_is_a_single_fixed_key():
    # There is ONE management chain, so every management write must take the SAME lock.
    st1 = _store_with_fake_pool()
    st2 = _store_with_fake_pool()
    with st1.management_advisory_lock():
        pass
    with st2.management_advisory_lock():
        pass
    assert st1._pool.log[0] == st2._pool.log[0]


def test_engagement_push_lock_keyed_per_engagement():
    st = _store_with_fake_pool()
    with st.engagement_push_lock("eng-1"):
        pass
    k2 = _engagement_advisory_key("eng-1")
    assert st._pool.log == [(LOCK_SQL, (_ADVISORY_NS_PUSH, k2)),
                            (UNLOCK_SQL, (_ADVISORY_NS_PUSH, k2))]
    assert -(2 ** 31) <= k2 < 2 ** 31          # valid signed int4
    # Distinct engagements -> distinct low keys; the push namespace never equals the operator one.
    assert _engagement_advisory_key("eng-1") != _engagement_advisory_key("eng-2")
    assert _ADVISORY_NS_PUSH != _advisory_keys("eng-1", "op")[0]


def test_locks_release_on_error():
    for ctx in ("management_advisory_lock", "engagement_push_lock"):
        st = _store_with_fake_pool()
        cm = st.management_advisory_lock() if ctx == "management_advisory_lock" \
            else st.engagement_push_lock("e")
        with pytest.raises(RuntimeError):
            with cm:
                raise RuntimeError("boom")
        assert "unlock" in st._pool.log[-1][0]   # unlocked even on error


# --------------------------------------------------------------------------- #
# handler-level (TestClient + MemoryStore)
# --------------------------------------------------------------------------- #
pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}
_BOB = {"x-ssl-client-fingerprint": "ccdd", "x-ssl-client-s-dn": "CN=operator:bob"}


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb,ccdd")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1,bob:eng-2")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _finding(fp="fp-a", sev="high", title="t", asset="h", **kw):
    f = {"fingerprint": fp, "severity": sev, "title": title, "asset": asset, "source": "nuclei"}
    f.update(kw)
    return f


# ── M9: namespaced idempotency ledger — no cross-operator leak ─────────────────
def test_idempotency_key_namespaced_no_cross_operator_leak(monkeypatch):
    c = _client(monkeypatch)
    # Alice records a result under a client-supplied Idempotency-Key.
    ra = c.post("/v1/push", headers={**_ALICE, "Idempotency-Key": "shared-key"},
                json={"engagement_id": "eng-1",
                      "findings": [_finding("fp-secretA", sev="critical", title="alice-only")]})
    assert ra.status_code == 200
    # Bob replays an EMPTY batch with the SAME key against his OWN engagement. Before the fix he
    # would receive Alice's cached result (her engagement_id + delta) — a cross-engagement leak.
    rb = c.post("/v1/push", headers={**_BOB, "Idempotency-Key": "shared-key"},
                json={"engagement_id": "eng-2", "findings": []})
    assert rb.status_code == 200
    body = rb.json()
    assert body["engagement_id"] == "eng-2"          # HIS engagement, not Alice's eng-1
    assert body.get("idempotent_replay") is not True  # not served from Alice's slot
    assert "fp-secretA" not in json.dumps(body)       # none of Alice's finding leaked


def test_same_operator_replay_still_short_circuits(monkeypatch):
    c = _client(monkeypatch)
    store = c.app.state.store

    def push():
        return c.post("/v1/push", headers={**_ALICE, "Idempotency-Key": "k1"},
                      json={"engagement_id": "eng-1",
                            "findings": [_finding(last_seen="2026-08-01T00:00:00Z")]})

    assert push().status_code == 200
    ev = len(store.events)
    r = push()
    assert r.json().get("idempotent_replay") is True   # a genuine same-party retry still replays
    assert len(store.events) == ev                     # and applies nothing


# ── M10 / M12: the push routes through both cross-worker locks when the store has them ──
def test_push_takes_engagement_and_management_locks(monkeypatch):
    c = _client(monkeypatch)
    store = c.app.state.store
    calls: list = []

    @contextmanager
    def rec_push(engagement_id):
        calls.append(("push", engagement_id))
        yield

    @contextmanager
    def rec_mgmt():
        calls.append(("mgmt",))
        yield

    # MemoryStore has neither by default (single-process); adding them proves the handler wires
    # each through _db_push_lock / _db_management_lock via getattr.
    store.engagement_push_lock = rec_push
    store.management_advisory_lock = rec_mgmt
    r = c.post("/v1/push", headers=_ALICE,
               json={"engagement_id": "eng-1", "findings": [_finding()]})
    assert r.status_code == 200
    assert ("push", "eng-1") in calls   # M12: per-engagement RMW lock
    assert ("mgmt",) in calls           # M10: management audit-chain lock


def test_management_audit_chain_stays_valid_after_push(monkeypatch):
    # Regression: routing every management append through the lock chokepoint must still produce
    # a valid, gapless hash chain.
    from core.audit_chain import verify_chain
    c = _client(monkeypatch)
    store = c.app.state.store
    assert c.post("/v1/push", headers=_ALICE,
                  json={"engagement_id": "eng-1", "findings": [_finding()]}).status_code == 200
    assert c.post("/v1/push", headers=_ALICE,
                  json={"engagement_id": "eng-1",
                        "findings": [_finding("fp-b", sev="low")]}).status_code == 200
    assert verify_chain(list(store.audit)) is True
    assert len(store.audit) >= 2


# ── L1: body-size cap + per-batch item caps ───────────────────────────────────
def test_oversize_body_rejected_by_content_length(monkeypatch):
    c = _client(monkeypatch)
    appmod = importlib.import_module("command_post.app")  # real module (pkg attr `app` is the FastAPI)
    monkeypatch.setattr(appmod, "_MAX_BODY_BYTES", 5)   # any real JSON body exceeds 5 bytes
    r = c.post("/v1/push", headers=_ALICE,
               json={"engagement_id": "eng-1", "findings": []})
    assert r.status_code == 413
    assert r.json()["error"] == "request body too large"


def test_push_rejects_too_many_findings(monkeypatch):
    c = _client(monkeypatch)
    appmod = importlib.import_module("command_post.app")  # real module (pkg attr `app` is the FastAPI)
    monkeypatch.setattr(appmod, "_MAX_FINDINGS_PER_PUSH", 2)
    findings = [_finding(f"fp{i}", sev="low") for i in range(3)]
    r = c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": findings})
    assert r.status_code == 413


def test_push_rejects_non_list_findings(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/push", headers=_ALICE,
               json={"engagement_id": "eng-1", "findings": {"not": "a list"}})
    assert r.status_code == 400


def test_audit_ingest_rejects_too_many_entries(monkeypatch):
    c = _client(monkeypatch)
    appmod = importlib.import_module("command_post.app")  # real module (pkg attr `app` is the FastAPI)
    monkeypatch.setattr(appmod, "_MAX_AUDIT_ENTRIES", 2)
    entries = [{"event_type": "cmd", "command": f"c{i}"} for i in range(3)]
    r = c.post("/v1/audit", headers=_ALICE,
               json={"engagement_id": "eng-1", "entries": entries})
    assert r.status_code == 413


def test_audit_ingest_rejects_non_list_entries(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/v1/audit", headers=_ALICE,
               json={"engagement_id": "eng-1", "entries": {"not": "a list"}})
    assert r.status_code == 400
