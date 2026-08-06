"""Freshness-gated retrieval (ADR 0009) — before a semantic query, if the index is behind the
source tables, run a synchronous delta sync so a semantic answer never lags a live count."""
import numpy as np

from src import database
from src.rag import store


def fake_embed(texts):
    # Deterministic non-zero vectors so cosine retrieval returns something rankable.
    return np.ones((len(texts), 4), dtype=np.float32)


def _db(tmp_path):
    database.init_db(str(tmp_path / "h.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)", ("e1", "T", "{}", "active", "2026-07-01", "2026-07-01"))
    return database


def _node(conn, value, updated_at):
    conn.execute(
        "INSERT INTO active_funnel_nodes (engagement_id,value,ntype,stage,selected,"
        "eliminated_stage,eliminated_reason,data_json,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("e1", value, "host", "fingerprint", 0, None, None, "{}", updated_at))


_NOFILES = "./__nofiles__"


# The index stamps chunks with wall-clock embed time; source rows carry wall-clock write time.
# In production a post-index edit is therefore newer than the index. Tests can't control the
# embed clock, so the "newer" row uses a far-future stamp to unambiguously post-date it.
_FUTURE = "2099-01-01T00:00:00"


def test_index_is_stale_when_source_newer_than_index(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com", "2026-07-02T00:00:00")
        store.sync_engagement("e1", embed_fn=fake_embed, conn=conn, base_dir=_NOFILES)
        assert store.index_is_stale("e1", conn=conn) is False        # just synced → fresh
        # A new node lands AFTER the last index, with no reindex.
        _node(conn, "b.example.com", _FUTURE)
        assert store.index_is_stale("e1", conn=conn) is True


def test_retrieve_fresh_syncs_before_returning(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        _node(conn, "a.example.com", "2026-07-02T00:00:00")
        store.sync_engagement("e1", embed_fn=fake_embed, conn=conn, base_dir=_NOFILES)
        # New node not yet indexed, written "after" the index.
        _node(conn, "newhost.example.com", _FUTURE)
        hits = store.retrieve_fresh("e1", "hosts", top_k=10, embed_fn=fake_embed,
                                    conn=conn, base_dir=_NOFILES)
    # The freshness gate synced the new node in, so it is retrievable in the same call.
    assert any("newhost.example.com" in h.text for h in hits)
