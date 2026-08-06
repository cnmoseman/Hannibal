"""Regression tests for the RAG write-lock contention fix.

The bug: index_engagement / sync_engagement held SQLite's single WAL writer across the
multi-second embed, so concurrent reindexes (and unrelated writes) blocked out the 30s
busy_timeout and returned HTTP 500 — a stress test produced 20/112 500s. The fix embeds
BEFORE opening the write transaction, so the lock is only held for the fast DELETE+INSERT.

These tests pin that ordering deterministically: while the embedder runs, a competing writer
on a second connection must be able to write (i.e. the reindex is NOT holding the write lock).
"""
import sqlite3

import numpy as np

from src import database
from src.rag import store
from src.rag.ingest import Chunk


def _fake_embed(texts):
    return np.ones((len(texts), 3), dtype=np.float32) / np.sqrt(3)


def _db(tmp_path):
    database.init_db(str(tmp_path / "h.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)",
            ("eng1", "T", "{}", "active", "2026-07-02", "2026-07-02"),
        )
    return str(tmp_path / "h.db")


def _chunks():
    return [
        Chunk("eng1", "osint", "web01", "open_ports", "rdp 3389 exposed", "osint:1"),
        Chunk("eng1", "osint", "web02", "tech", "nginx detected", "osint:2"),
    ]


def _probe_competing_write(db_path: str, result: dict):
    """Try a quick write on an independent connection; record whether it was locked out."""
    c2 = sqlite3.connect(db_path)
    c2.execute("PRAGMA busy_timeout=250")
    try:
        c2.execute("UPDATE engagements SET name='touched' WHERE id='eng1'")
        c2.commit()
        result["locked_out"] = False
    except sqlite3.OperationalError as exc:
        result["locked_out"] = "locked" in str(exc).lower()
    finally:
        c2.close()


def test_index_embed_runs_outside_write_lock(tmp_path):
    db_path = _db(tmp_path)
    result = {}

    def probing_embed(texts):
        _probe_competing_write(db_path, result)   # runs DURING the embed step
        return _fake_embed(texts)

    # No conn → index_engagement owns its own connection/transaction (the real reindex path).
    store.index_engagement("eng1", chunks=_chunks(), embed_fn=probing_embed)

    assert result.get("locked_out") is False, "embed ran while the write lock was held"
    assert store.index_size("eng1") == 2   # and the index was still built correctly


def test_sync_embed_runs_outside_write_lock(tmp_path):
    db_path = _db(tmp_path)
    # seed a finding so ingest yields a chunk that sync must embed (new ref → changed)
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO findings (engagement_id, attack_technique_id, title, description, severity, created_at) "
            "VALUES (?,?,?,?,?,?)",
            ("eng1", "T1190", "Exposed admin panel", "admin panel reachable", "high", "2026-07-02"),
        )
    result = {}

    def probing_embed(texts):
        _probe_competing_write(db_path, result)
        return _fake_embed(texts)

    store.sync_engagement("eng1", embed_fn=probing_embed, base_dir=str(tmp_path))

    assert result.get("locked_out") is False, "sync embed ran while the write lock was held"


def test_manual_reindex_is_single_flight(tmp_path, monkeypatch):
    """Two concurrent manual reindexes of the same engagement: one runs, the other gets 409."""
    _db(tmp_path)
    import threading
    import time

    from src.api.routes import intel as intel_route

    # make the reindex slow so the second call overlaps it
    def slow_index(engagement_id):
        time.sleep(0.4)
        return 1

    monkeypatch.setattr(intel_route, "_require_engagement", lambda eid: None)
    monkeypatch.setattr("src.rag.store.index_engagement", slow_index)

    codes = []

    def call():
        try:
            intel_route.reindex("eng1")
            codes.append(200)
        except Exception as exc:  # HTTPException
            codes.append(getattr(exc, "status_code", "err"))

    t1 = threading.Thread(target=call)
    t2 = threading.Thread(target=call)
    t1.start()
    time.sleep(0.05)   # ensure t1 claims the slot first
    t2.start()
    t1.join()
    t2.join()

    assert sorted(str(c) for c in codes) == ["200", "409"], f"expected one 200 + one 409, got {codes}"
