"""Unit tests for PgStore.prune_expired (R4 retention).

The prune is the R4 retention fix: the transient `idempotency` dedup ledger is
allowed to expire past a window, while the hash-chained audit tables
(operator_audit, audit_chain) and the pull-cursor `event_log` / aggregate
`command_log` are NEVER touched. These tests drive prune_expired with a fake
pool + cursor (no Postgres needed), asserting exactly which table the DELETE
hits and which are provably left alone. Live DB behavior is covered by the
docker e2e like the rest of PgStore.
"""

import pytest

from command_post.db import PgStore


class FakeCursor:
    def __init__(self, rowcount: int):
        self.rowcount = rowcount
        self.executed: list[tuple[str, tuple]] = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        self.executed.append((sql, params))


class FakeConn:
    def __init__(self, cur: FakeCursor):
        self._cur = cur

    def cursor(self):
        return self._cur


class FakeConnCtx:
    def __init__(self, conn: FakeConn):
        self._conn = conn

    def __enter__(self):
        return self._conn

    def __exit__(self, *a):
        return False


class FakePool:
    def __init__(self, cur: FakeCursor):
        self._conn = FakeConn(cur)

    def connection(self):
        return FakeConnCtx(self._conn)


def _store_with(rowcount: int) -> tuple[PgStore, FakeCursor]:
    # Bypass __init__ (which imports psycopg + opens a pool) — we only exercise
    # prune_expired, which needs nothing but self._pool.
    store = PgStore.__new__(PgStore)
    cur = FakeCursor(rowcount)
    store._pool = FakePool(cur)
    return store, cur


def test_prune_deletes_only_aged_idempotency_rows():
    store, cur = _store_with(rowcount=7)
    removed = store.prune_expired(retention_days=30)
    assert removed == 7
    assert len(cur.executed) == 1
    sql, params = cur.executed[0]
    assert "DELETE FROM idempotency" in sql
    # The window is a bound parameter, not string-interpolated.
    assert params == (30,)
    assert "now() - make_interval" in sql


def test_prune_never_touches_chained_or_cursor_tables():
    store, cur = _store_with(rowcount=0)
    store.prune_expired(retention_days=1)
    all_sql = " ".join(sql for sql, _ in cur.executed)
    # The hash-chained audit tables MUST NOT be pruned (breaks verification),
    # nor the pull-cursor / aggregate tables.
    for forbidden in ("operator_audit", "audit_chain", "event_log", "command_log"):
        assert forbidden not in all_sql, f"prune must not reference {forbidden}"


def test_prune_rejects_non_positive_window():
    store, cur = _store_with(rowcount=0)
    for bad in (0, -1, -30):
        with pytest.raises(ValueError):
            store.prune_expired(retention_days=bad)
    # Rejected before any SQL runs — never a prune-everything footgun.
    assert cur.executed == []


def test_prune_default_window_is_bounded():
    store, cur = _store_with(rowcount=3)
    removed = store.prune_expired()
    assert removed == 3
    _, params = cur.executed[0]
    assert params == (30,)  # default retention window


def test_maintenance_sweep_started_on_startup_and_cancelled_on_shutdown(monkeypatch):
    # The daily maintenance sweep is wired as a startup background task and torn down on
    # shutdown. (It sleeps until the daily tick, so it never touches the DB during the test.)
    monkeypatch.setenv("COMMAND_POST_TRUSTED_FPS", "")
    monkeypatch.setenv("COMMAND_POST_RBAC", "")
    monkeypatch.setenv("COMMAND_POST_VIEWER_PASS", "changeme")
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    import importlib

    from fastapi.testclient import TestClient
    app = importlib.import_module("command_post.app").create_app()
    with TestClient(app) as c:              # entering runs the ASGI startup event
        assert c.get("/healthz").status_code == 200
        task = app.state._maintenance_task
        assert task is not None and not task.done()   # running (sleeping until the daily tick)
    # Leaving the context runs shutdown, which cancels the sweep.
    assert app.state._maintenance_task.done()
