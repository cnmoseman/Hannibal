"""R1 multi-worker fix — PgStore.advisory_lock + _advisory_keys.

The advisory lock serializes the audit read-tip -> seq -> INSERT section across worker
PROCESSES (not just threads), closing the seq-collision race that blocked >1 worker. These
tests drive it with a fake pool (no Postgres); the live behavior is exercised by the docker e2e.
"""
from contextlib import contextmanager

import pytest

from command_post.db import _ADVISORY_NS, PgStore, _advisory_keys

LOCK_SQL = "SELECT pg_advisory_lock(%s::int4, %s::int4)"
UNLOCK_SQL = "SELECT pg_advisory_unlock(%s::int4, %s::int4)"


class FakeCursor:
    def __init__(self, conn):
        self._conn = conn

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        if self._conn.fail_unlock and "unlock" in sql:
            raise RuntimeError("unlock failed on a live session")
        self._conn.log.append((sql, params))


class FakeConn:
    def __init__(self, log, fail_unlock=False):
        self.log = log
        self.fail_unlock = fail_unlock
        self.closed = 0

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = 1


class FakePool:
    def __init__(self, fail_unlock=False):
        self.log: list = []
        self.borrows = 0
        self.conns: list = []
        self._fail_unlock = fail_unlock

    @contextmanager
    def connection(self):
        self.borrows += 1
        c = FakeConn(self.log, fail_unlock=self._fail_unlock)
        self.conns.append(c)
        yield c


def _store_with_fake_pool(fail_unlock=False) -> PgStore:
    st = PgStore.__new__(PgStore)   # bypass __init__ (no psycopg / DB needed)
    st._pool = FakePool(fail_unlock=fail_unlock)
    return st


def test_advisory_keys_deterministic_and_namespaced():
    k = _advisory_keys("eng1", "op1")
    assert k == _advisory_keys("eng1", "op1")
    assert k[0] == _ADVISORY_NS
    assert -(2 ** 31) <= k[1] < 2 ** 31   # valid signed int4


def test_advisory_keys_distinct_per_pair():
    assert _advisory_keys("eng1", "op1") != _advisory_keys("eng1", "op2")
    assert _advisory_keys("eng1", "op1") != _advisory_keys("eng2", "op1")
    # boundary is delimited, so ("ab","c") and ("a","bc") don't collide
    assert _advisory_keys("ab", "c") != _advisory_keys("a", "bc")


def test_advisory_lock_acquires_then_releases_on_one_connection():
    st = _store_with_fake_pool()
    k1, k2 = _advisory_keys("e", "o")
    with st.advisory_lock("e", "o"):
        assert st._pool.log == [(LOCK_SQL, (k1, k2))]     # acquired, not yet released
    assert st._pool.log == [(LOCK_SQL, (k1, k2)), (UNLOCK_SQL, (k1, k2))]
    assert st._pool.borrows == 1   # lock + unlock share the one held connection


def test_advisory_lock_uses_int4_casts():
    # F1: the 2-arg overload only resolves if the keys are int4; the casts pin it.
    st = _store_with_fake_pool()
    with st.advisory_lock("e", "o"):
        pass
    assert all("::int4" in sql for sql, _ in st._pool.log)


def test_advisory_lock_releases_on_error():
    st = _store_with_fake_pool()
    k1, k2 = _advisory_keys("e", "o")
    with pytest.raises(RuntimeError):
        with st.advisory_lock("e", "o"):
            raise RuntimeError("boom")
    assert st._pool.log[-1] == (UNLOCK_SQL, (k1, k2))


def test_advisory_lock_drops_connection_when_unlock_fails():
    # F5: a failed unlock must CLOSE the connection (releasing the lock server-side) rather than
    # return it to the pool still holding the lock.
    st = _store_with_fake_pool(fail_unlock=True)
    with st.advisory_lock("e", "o"):
        pass
    conn = st._pool.conns[0]
    assert conn.closed == 1, "connection must be closed when unlock raises"
