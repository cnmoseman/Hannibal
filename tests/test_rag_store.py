"""Engagement Intel RAG slice 2 — vector store + cosine top-K retrieval.

Uses a deterministic bag-of-keywords fake embedder so the store/retrieval logic is
tested without downloading or running the real fastembed model. A guarded smoke test
exercises the real embedder only when RUN_FASTEMBED=1.
"""
import os

import numpy as np
import pytest

from src import database
from src.rag import store
from src.rag.ingest import Chunk

_VOCAB = ["rdp", "nginx", "admin", "ssh", "port", "subdomain", "sql"]


def fake_embed(texts):
    """Normalized bag-of-keywords vectors — cosine similarity is meaningful + deterministic."""
    out = []
    for t in texts:
        tl = (t or "").lower()
        v = np.array([1.0 if w in tl else 0.0 for w in _VOCAB], dtype=np.float32)
        n = np.linalg.norm(v)
        if n == 0:
            v = np.ones(len(_VOCAB), dtype=np.float32)
            n = np.linalg.norm(v)
        out.append(v / n)
    return np.array(out, dtype=np.float32)


def _db(tmp_path):
    database.init_db(str(tmp_path / "h.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)",
            ("eng1", "T", "{}", "active", "2026-07-02", "2026-07-02"),
        )


def _chunks():
    return [
        Chunk("eng1", "osint", "web01", "open_ports", "RDP 3389 exposed on web01", "osint:1"),
        Chunk("eng1", "osint", "web02", "tech", "nginx server detected on web02", "osint:2"),
        Chunk("eng1", "command", "web03", "command", "ssh login banner on web03", "audit:1"),
    ]


# ── serialization ─────────────────────────────────────────────────────────────

def test_blob_roundtrip():
    v = np.array([0.1, 0.2, 0.3], dtype=np.float32)
    back = store._from_blob(store._to_blob(v))
    assert np.allclose(v, back)


# ── indexing ──────────────────────────────────────────────────────────────────

def test_index_and_size(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        n = store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        assert n == 3
        assert store.index_size("eng1", conn=conn) == 3


def test_index_replaces_not_appends(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        assert store.index_size("eng1", conn=conn) == 3  # replaced, not doubled


def test_index_empty_clears(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        store.index_engagement("eng1", chunks=[], embed_fn=fake_embed, conn=conn)
        assert store.index_size("eng1", conn=conn) == 0


# ── retrieval ─────────────────────────────────────────────────────────────────

def test_retrieve_ranks_relevant_first(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        hits = store.retrieve("eng1", "is any rdp exposed?", top_k=3, embed_fn=fake_embed, conn=conn)
    assert hits
    assert "RDP" in hits[0].text            # rdp chunk ranks first
    assert hits[0].score >= hits[-1].score  # sorted descending
    assert hits[0].host == "web01"


def test_retrieve_boosts_host_named_in_query(tmp_path):
    """A chunk whose host is named verbatim in the query outranks a higher-cosine chunk on a
    different host, so host-specific questions surface that host's OWN records (grounding audit
    2026-07-30). The boost is conditional: a query that doesn't name the host ranks by cosine."""
    _db(tmp_path)
    chunks = [
        # portal's own record — LOWER cosine to "nginx port" (only 'nginx')
        Chunk("eng1", "funnel", "portal.example.com", "fingerprint", "nginx",
              "funnel_node:portal.example.com"),
        # a different host — HIGHER cosine ('nginx' + 'port')
        Chunk("eng1", "osint", "web02", "tech", "nginx port admin", "osint:9"),
    ]
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=chunks, embed_fn=fake_embed, conn=conn)
        # control — host NOT named → pure cosine puts the richer web02 chunk first
        ctrl = store.retrieve("eng1", "nginx port", top_k=2, embed_fn=fake_embed, conn=conn)
        assert ctrl[0].host == "web02"
        # host named → boost lifts portal's own chunk to the top despite lower cosine
        hits = store.retrieve("eng1", "nginx port on portal.example.com",
                              top_k=2, embed_fn=fake_embed, conn=conn)
        assert hits[0].host == "portal.example.com"
        assert hits[0].ref == "funnel_node:portal.example.com"


def test_retrieve_respects_top_k(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        hits = store.retrieve("eng1", "nginx", top_k=1, embed_fn=fake_embed, conn=conn)
    assert len(hits) == 1
    assert "nginx" in hits[0].text


def test_retrieve_empty_query_and_no_index(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        assert store.retrieve("eng1", "", embed_fn=fake_embed, conn=conn) == []
        # no index built yet
        assert store.retrieve("eng1", "rdp", embed_fn=fake_embed, conn=conn) == []


def test_retrieve_dim_mismatch_is_safe(tmp_path):
    _db(tmp_path)
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        # A query embedder with a different dimensionality must not crash retrieval.
        other = lambda texts: np.ones((len(texts), 3), dtype=np.float32)
        assert store.retrieve("eng1", "rdp", embed_fn=other, conn=conn) == []


# ── retrieval matrix cache ──────────────────────────────────────────────────────

def test_retrieve_cache_hit_returns_same_results(tmp_path):
    """A repeat query for the same engagement takes the cache hit path and returns identical
    results (the cached matrix is read-only, so the host boost doesn't corrupt it)."""
    _db(tmp_path)   # _reset_intel_matrix_cache (autouse) isolates the module-global cache per test
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        a = store.retrieve("eng1", "nginx", top_k=3, embed_fn=fake_embed, conn=conn)
        assert "eng1" in store._MATRIX_CACHE            # first call populated the cache
        b = store.retrieve("eng1", "nginx", top_k=3, embed_fn=fake_embed, conn=conn)  # hit path
    assert [(h.ref, round(h.score, 5)) for h in a] == [(h.ref, round(h.score, 5)) for h in b]


def test_retrieve_cache_invalidates_on_reindex(tmp_path):
    """The cache MUST NOT serve stale results after the index changes. Re-indexing with different
    content (fewer rows + new text) flips the (count, max_id) token, forcing a rebuild — the
    writers no longer drop the cache, so this exercises the token, not an explicit drop."""
    _db(tmp_path)
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        first = store.retrieve("eng1", "rdp", top_k=3, embed_fn=fake_embed, conn=conn)
        assert any("RDP" in h.text for h in first)      # rdp chunk present + cached
        # Replace the whole index with a single, different chunk — the rdp chunk is gone.
        store.index_engagement("eng1", chunks=[Chunk("eng1", "osint", "web09", "tech",
                               "nginx only here", "osint:99")], embed_fn=fake_embed, conn=conn)
        second = store.retrieve("eng1", "rdp", top_k=3, embed_fn=fake_embed, conn=conn)
    assert [h.text for h in second] == ["nginx only here"]   # fresh data, not the stale cache


def test_retrieve_cache_token_rebuilds_without_writer_drop(tmp_path):
    """Direct proof the (count, max_id) token forces a rebuild on its own. Insert a row STRAIGHT
    into intel_chunks — bypassing index_engagement/sync_engagement entirely — which is exactly what
    a cross-process writer would do (no in-process cache drop happens). retrieve() must still pick
    up the new row purely because MAX(id) advanced."""
    _db(tmp_path)
    with database.get_conn() as conn:
        store.index_engagement("eng1", chunks=_chunks(), embed_fn=fake_embed, conn=conn)
        store.retrieve("eng1", "nginx", top_k=3, embed_fn=fake_embed, conn=conn)   # populate cache
        assert "eng1" in store._MATRIX_CACHE
        # Raw insert — no store writer involved, so nothing clears the cache explicitly.
        vec = fake_embed(["sql injection on web05"])[0]
        conn.execute(
            "INSERT INTO intel_chunks "
            "(engagement_id, source, host, kind, text, ref, embedding, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            ("eng1", "osint", "web05", "vuln", "sql injection on web05", "osint:sql",
             store._to_blob(vec), "2026-07-03"),
        )
        hits = store.retrieve("eng1", "sql", top_k=5, embed_fn=fake_embed, conn=conn)
    assert any(h.ref == "osint:sql" for h in hits)   # rebuilt off the token, not a writer drop


# ── real embedder (opt-in) ────────────────────────────────────────────────────

@pytest.mark.skipif(os.environ.get("RUN_FASTEMBED") != "1",
                    reason="set RUN_FASTEMBED=1 to exercise the real fastembed model")
def test_real_embedder_shape_and_norm():
    from src.rag.embedder import embed_texts, EMBED_DIM
    vecs = embed_texts(["hello world", "rdp exposed"])
    assert vecs.shape == (2, EMBED_DIM)
    assert np.allclose(np.linalg.norm(vecs, axis=1), 1.0, atol=1e-3)  # L2-normalized
