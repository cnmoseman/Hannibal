"""Engagement Intel RAG slice 3 — incremental sync, background trigger, endpoints."""
import threading

import numpy as np
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import database
from src.rag import store
from src.api.routes.intel import router


def fake_embed(texts):
    return np.zeros((len(texts), 4), dtype=np.float32)


def _db(tmp_path):
    database.init_db(str(tmp_path / "h.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)",
            ("eng1", "T", "{}", "active", "2026-07-02", "2026-07-02"),
        )


def _add_finding(conn, fid_title, data_json="{}"):
    conn.execute(
        "INSERT INTO osint_findings (engagement_id,source,finding_type,title,data_json,created_at) "
        "VALUES (?,?,?,?,?,?)",
        ("eng1", "shodan", "info", fid_title, data_json, "2026-07-02"),
    )


_NO_FILES = "./__no_such_dir__"


# ── incremental sync ──────────────────────────────────────────────────────────

def test_sync_indexes_new_and_removes_stale(tmp_path):
    _db(tmp_path)
    base = str(tmp_path / "nofiles")
    with database.get_conn() as conn:
        _add_finding(conn, "finding one")
        r1 = store.sync_engagement("eng1", embed_fn=fake_embed, conn=conn, base_dir=base)
        assert r1 == {"total": 1, "updated": 1, "removed": 0}

        # Second finding → only the new chunk is embedded.
        _add_finding(conn, "finding two")
        r2 = store.sync_engagement("eng1", embed_fn=fake_embed, conn=conn, base_dir=base)
        assert r2["total"] == 2 and r2["updated"] == 1 and r2["removed"] == 0
        assert store.index_size("eng1", conn=conn) == 2

        # Nothing changed → no work.
        r3 = store.sync_engagement("eng1", embed_fn=fake_embed, conn=conn, base_dir=base)
        assert r3["updated"] == 0 and r3["removed"] == 0

        # Delete a finding → its chunk is pruned.
        conn.execute("DELETE FROM osint_findings WHERE title='finding two'")
        r4 = store.sync_engagement("eng1", embed_fn=fake_embed, conn=conn, base_dir=base)
        assert r4["removed"] == 1 and r4["total"] == 1
        assert store.index_size("eng1", conn=conn) == 1


def test_sync_reembeds_changed_text(tmp_path):
    _db(tmp_path)
    base = str(tmp_path / "nofiles")
    with database.get_conn() as conn:
        _add_finding(conn, "original title")
        store.sync_engagement("eng1", embed_fn=fake_embed, conn=conn, base_dir=base)
        # Edit the finding's data → chunk text changes → re-embedded (same ref).
        conn.execute("UPDATE osint_findings SET data_json=? WHERE title='original title'",
                     ('{"host": "new.example.com"}',))
        r = store.sync_engagement("eng1", embed_fn=fake_embed, conn=conn, base_dir=base)
        assert r["updated"] == 1 and r["removed"] == 0 and r["total"] == 1


# ── background trigger ────────────────────────────────────────────────────────

def test_schedule_reindex_runs_in_background(monkeypatch):
    done = threading.Event()
    seen = {}

    def _fake_sync(engagement_id, **kw):
        seen["id"] = engagement_id
        done.set()
        return {"total": 0, "updated": 0, "removed": 0}

    monkeypatch.setattr(store, "sync_engagement", _fake_sync)
    started = store.schedule_reindex("engX", base_dir="whatever")
    assert started is True
    assert done.wait(timeout=3.0)
    assert seen["id"] == "engX"


# ── endpoints ─────────────────────────────────────────────────────────────────

@pytest.fixture
def client(tmp_path, monkeypatch):
    _db(tmp_path)
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_status_endpoint(client, monkeypatch):
    monkeypatch.setattr("src.rag.store.index_size", lambda eid: 7)
    r = client.get("/api/intel/status/eng1")
    assert r.status_code == 200
    assert r.json() == {"engagement_id": "eng1", "indexed": 7}


def test_status_endpoint_404_unknown_engagement(client):
    r = client.get("/api/intel/status/nope")
    assert r.status_code == 404


def test_reindex_endpoint(client, monkeypatch):
    monkeypatch.setattr("src.rag.store.index_engagement", lambda eid: 12)
    r = client.post("/api/intel/reindex/eng1")
    assert r.status_code == 200
    assert r.json()["indexed"] == 12


def test_reindex_endpoint_503_when_embedder_missing(client, monkeypatch):
    def _boom(eid):
        raise RuntimeError("fastembed is not installed")
    monkeypatch.setattr("src.rag.store.index_engagement", _boom)
    r = client.post("/api/intel/reindex/eng1")
    assert r.status_code == 503
