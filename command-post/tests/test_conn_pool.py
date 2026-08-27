"""Unit tests for PgStore's connection pool (db._ConnectionPool).

The pool is the R1 reliability fix: DB ops borrow a connection each and run
concurrently instead of serializing on one shared connection under a global
lock. These tests drive the pool with fake connections (no Postgres needed);
PgStore's live DB behavior is exercised by the docker e2e, like the rest of it.
"""

import threading
import time

from command_post.db import _ConnectionPool


class FakeInfo:
    def __init__(self, status: int = 0):
        self.transaction_status = status  # psycopg TransactionStatus (0=IDLE, 3=INERROR)


class FakeConn:
    _n = 0

    def __init__(self):
        FakeConn._n += 1
        self.id = FakeConn._n
        self.closed = 0
        self.broken = False          # psycopg3 flags an unrecoverable connection here
        self.rolled_back = 0
        self.info = FakeInfo(0)

    def close(self):
        self.closed = 1

    def rollback(self):
        self.rolled_back += 1


def _factory():
    return FakeConn()


def test_healthy_connection_is_reused():
    pool = _ConnectionPool(_factory, maxsize=4)
    with pool.connection() as c1:
        first = c1
    with pool.connection() as c2:
        # Serial borrows of a healthy conn reuse the same object, not a new open.
        assert c2 is first


def test_closed_connection_is_discarded_and_replaced():
    pool = _ConnectionPool(_factory, maxsize=4)
    with pool.connection() as c1:
        c1.closed = 1  # simulate a dropped/restarted Postgres
    with pool.connection() as c2:
        assert c2 is not c1
        assert not c2.closed


def test_exception_returns_healthy_connection_to_pool():
    # A healthy connection whose op merely RAISED (a rolled-back tx, a unique-violation the
    # caller catches) must be reused, not churned closed on every error (review finding #4).
    pool = _ConnectionPool(_factory, maxsize=4)
    seen = {}
    try:
        with pool.connection() as c1:
            seen["c"] = c1
            raise RuntimeError("ordinary business error")
    except RuntimeError:
        pass
    assert seen["c"].closed == 0, "healthy conn must NOT be closed on an ordinary error"
    with pool.connection() as c2:
        assert c2 is seen["c"], "healthy conn should be reused from the pool"


def test_exception_closes_a_broken_connection():
    # A genuinely broken connection (driver set .broken) is still discarded on error.
    pool = _ConnectionPool(_factory, maxsize=4)
    seen = {}
    try:
        with pool.connection() as c1:
            c1.broken = True  # unrecoverable: network drop / protocol desync
            seen["c"] = c1
            raise RuntimeError("network drop")
    except RuntimeError:
        pass
    assert seen["c"].closed == 1, "a broken conn must be discarded"
    with pool.connection() as c2:
        assert c2 is not seen["c"]


def test_dirty_transaction_is_rolled_back_before_reuse():
    # A connection left in an aborted transaction is rolled back, then returned — not leaked
    # with a poisoned tx state.
    pool = _ConnectionPool(_factory, maxsize=2)
    seen = {}
    try:
        with pool.connection() as c1:
            c1.info.transaction_status = 3  # INERROR
            seen["c"] = c1
            raise RuntimeError("stmt failed mid-transaction")
    except RuntimeError:
        pass
    assert seen["c"].rolled_back == 1, "aborted tx must be cleared before reuse"
    assert seen["c"].closed == 0
    with pool.connection() as c2:
        assert c2 is seen["c"]  # cleaned and reused


def test_concurrent_borrows_get_distinct_connections():
    pool = _ConnectionPool(_factory, maxsize=4)
    with pool.connection() as c1:
        with pool.connection() as c2:
            assert c1 is not c2  # two live borrows => two connections


def test_maxsize_blocks_a_third_borrow_until_one_is_returned():
    pool = _ConnectionPool(_factory, maxsize=1)
    held = threading.Event()
    proceed = threading.Event()
    got_second = threading.Event()

    def worker_a():
        with pool.connection():
            held.set()
            proceed.wait(2)  # keep the only slot busy

    def worker_b():
        held.wait(2)
        with pool.connection():  # must block until A releases
            got_second.set()

    ta = threading.Thread(target=worker_a)
    tb = threading.Thread(target=worker_b)
    ta.start()
    tb.start()
    # A holds the single slot; B cannot acquire yet.
    assert held.wait(2)
    time.sleep(0.1)
    assert not got_second.is_set(), "second borrow acquired past maxsize=1"
    proceed.set()  # let A release
    assert got_second.wait(2), "second borrow never acquired after release"
    ta.join(2)
    tb.join(2)


def test_close_closes_all_free_connections():
    pool = _ConnectionPool(_factory, maxsize=4)
    with pool.connection() as c1:
        pass
    with pool.connection() as c2:
        pass
    # Both borrows reused/returned one healthy conn; close() must shut it.
    pool.close()
    assert c1.closed == 1 or c2.closed == 1
