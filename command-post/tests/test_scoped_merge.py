"""ITEM 8 — scoped-merge aggregates.

PgStore.aggregates_subset issues an index-backed ANY() scoped read (never a whole-table SELECT)
and write_aggregates upserts only the changed rows — exercised with a fake pool (no Postgres).
The push handler no longer full-scans store.aggregates, writes only changed rows, preserves
disjoint prior batches, and idempotent-replays identical re-pushes — exercised over TestClient
+ MemoryStore. The correctness anchor (merge is batch-local) lives in test_fingerprint.py.
"""

from __future__ import annotations

import importlib
from contextlib import contextmanager

import pytest

from command_post.db import PgStore
from core.fingerprint import AggFinding


# --------------------------------------------------------------------------- #
# Fake pool: records the SQL each op issues and serves queued fetchall() rows.
# --------------------------------------------------------------------------- #
class FakeCursor:
    def __init__(self, conn):
        self._c = conn

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        self._c.log.append((sql, params))

    def fetchall(self):
        return self._c.rows.pop(0) if self._c.rows else []


class FakeConn:
    def __init__(self, log, rows):
        self.log = log
        self.rows = rows
        self.closed = 0

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = 1


class FakePool:
    def __init__(self, rows=None):
        self.log: list = []
        self.rows = rows if rows is not None else []

    @contextmanager
    def connection(self):
        yield FakeConn(self.log, self.rows)


def _pg(rows=None) -> PgStore:
    st = PgStore.__new__(PgStore)          # bypass __init__ (no psycopg / DB)
    st._pool = FakePool(rows=rows)
    st._Json = lambda o: o                 # identity JSON adapter for _upsert_agg
    return st


def _agg(fp="fp-a", eng="eng-1", **kw) -> AggFinding:
    base = dict(engagement_id=eng, fingerprint=fp, source="nuclei", severity="critical",
                title="RCE", asset="h1", reported_by={"bob", "alice"},
                first_seen="2026-01-01T00:00:00+00:00", last_seen="2026-01-02T00:00:00+00:00",
                data={"k": "v"}, data_operator="alice", promoted=True, withdrawn_by=set(),
                withdrawn=False, lead_withdrawn=False, withdrawn_reason="", withdrawn_at="")
    base.update(kw)
    return AggFinding(**base)


# ── PgStore db-level ──────────────────────────────────────────────────────────

def test_aggregates_subset_scopes_query():
    st = _pg(rows=[[]])   # one scoped query, no rows back
    out = st.aggregates_subset({("eng-1", "fp-a"), ("eng-1", "fp-b")})
    assert out == {}
    assert len(st._pool.log) == 1, "one engagement -> one index-backed query"
    sql, params = st._pool.log[0]
    assert "fingerprint = ANY" in sql
    assert "WHERE engagement_id = %s" in sql
    assert params[0] == "eng-1"
    assert sorted(params[1]) == ["fp-a", "fp-b"]   # only the batch fps are bound
    # no bare whole-table read: every SELECT the subset issues is WHERE-scoped
    assert "FROM findings_agg" in sql and "WHERE" in sql


def test_aggregates_subset_empty_returns_empty_no_query():
    st = _pg()
    assert st.aggregates_subset(set()) == {}
    assert st._pool.log == []   # zero SQL for an empty batch


def test_write_aggregates_upserts_only_given_rows():
    st = _pg()
    st.write_aggregates([_agg()])
    assert len(st._pool.log) == 1, "one changed row -> one upsert (O(changed))"
    sql, params = st._pool.log[0]
    assert "INSERT INTO findings_agg" in sql
    assert "ON CONFLICT (engagement_id, fingerprint) DO UPDATE" in sql
    assert params[0] == "eng-1" and params[1] == "fp-a"
    assert params[6] == ["alice", "bob"]   # reported_by sorted
    assert params[11] is True              # promoted


def test_write_aggregates_empty_noop():
    st = _pg()
    st.write_aggregates([])
    assert st._pool.log == []


# ── handler-level (TestClient + MemoryStore) ──────────────────────────────────
pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

_ALICE = {"x-ssl-client-fingerprint": "aabb", "x-ssl-client-s-dn": "CN=operator:alice"}


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "aabb")
    monkeypatch.setenv("COMMAND_POST_RBAC", "alice:eng-1")
    return TestClient(importlib.import_module("command_post.app").create_app())


def _push(c, fp, sev="high", asset="h1", last_seen=None, key=None):
    f = {"fingerprint": fp, "severity": sev, "title": "t", "asset": asset, "source": "nuclei"}
    if last_seen:
        f["last_seen"] = last_seen
    hdr = dict(_ALICE)
    if key:
        hdr["Idempotency-Key"] = key
    return c.post("/v1/push", headers=hdr, json={"engagement_id": "eng-1", "findings": [f]})


def test_push_does_not_full_scan_aggregates(monkeypatch):
    c = _client(monkeypatch)
    assert _push(c, "fp-a").status_code == 200
    store = c.app.state.store

    class _NoScan(dict):
        def values(self):
            raise AssertionError("push must not scan store.aggregates rows")

        def items(self):
            raise AssertionError("push must not scan store.aggregates rows")

        def __iter__(self):
            raise AssertionError("push must not scan store.aggregates rows")

    store.aggregates = _NoScan(store.aggregates)
    # A new batch must merge/write via the batch-scoped subset path, never a full scan.
    assert _push(c, "fp-b", sev="low", asset="h2").status_code == 200
    assert ("eng-1", "fp-b") in store.aggregates   # __contains__, never a row scan


def test_push_writes_only_changed_rows(monkeypatch):
    c = _client(monkeypatch)
    store = c.app.state.store
    c.post("/v1/push", headers=_ALICE, json={"engagement_id": "eng-1", "findings": [
        {"fingerprint": "fp-crit", "severity": "critical", "title": "a", "asset": "h1",
         "source": "nuclei", "last_seen": "2026-08-01T00:00:00Z"},
        {"fingerprint": "fp-high", "severity": "high", "title": "b", "asset": "h2",
         "source": "nuclei", "last_seen": "2026-08-01T00:00:00Z"}]})
    high_before = store.aggregates[("eng-1", "fp-high")]
    ev_before = len(store.events)
    r = _push(c, "fp-crit", sev="critical", last_seen="2026-08-02T00:00:00Z")
    assert r.status_code == 200
    assert r.json()["delta"]["changed"] == ["fp-crit"]
    assert len(store.events) - ev_before == 1               # one event, not two
    assert store.aggregates[("eng-1", "fp-high")] is high_before  # unwritten, byte-identical
    assert store.aggregates[("eng-1", "fp-crit")].last_seen == "2026-08-02T00:00:00Z"


def test_disjoint_second_batch_preserves_first(monkeypatch):
    c = _client(monkeypatch)
    store = c.app.state.store
    assert _push(c, "fp-a").status_code == 200
    assert _push(c, "fp-b", sev="low", asset="h2").status_code == 200
    keys = set(store.aggregates)
    assert ("eng-1", "fp-a") in keys and ("eng-1", "fp-b") in keys


def test_identical_repush_is_idempotent_replay(monkeypatch):
    c = _client(monkeypatch)
    store = c.app.state.store
    assert _push(c, "fp-a", last_seen="2026-08-01T00:00:00Z", key="b1").status_code == 200
    ev_before = len(store.events)
    r = _push(c, "fp-a", last_seen="2026-08-01T00:00:00Z", key="b1")
    assert r.json().get("idempotent_replay") is True
    assert len(store.events) == ev_before   # no new event, no write on a genuine replay
