"""Slice 2 — vector store + retrieval for the Engagement Intel RAG.

Embeds ingested Chunks (slice 1) with the local embedder and persists them in the
`intel_chunks` table; retrieval loads an engagement's vectors and does numpy cosine
top-K (fine to ~10k chunks; swap for HNSW/sqlite-vec only if an engagement outgrows it).

`embed_fn` is injectable so the store/retrieval logic is testable without loading the
real model — it defaults to the fastembed embedder.
"""
from __future__ import annotations

import logging
import os
import sqlite3
import threading
from collections import OrderedDict
from dataclasses import dataclass

from src.database import Error as _DB_ERR   # union of stdlib + sqlcipher3 DB errors (see src.database)
from datetime import datetime, timezone
from typing import Callable, Optional

import numpy as np

from src.rag.ingest import Chunk, ingest_engagement

log = logging.getLogger(__name__)

EmbedFn = Callable[[list[str]], np.ndarray]


@dataclass(frozen=True)
class Retrieved:
    """A retrieved chunk plus its similarity score (higher = more relevant)."""
    source: str
    host: str
    kind: str
    text: str
    ref: str
    score: float


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _to_blob(vec) -> bytes:
    return np.asarray(vec, dtype=np.float32).tobytes()


def _from_blob(blob: bytes) -> np.ndarray:
    return np.frombuffer(blob, dtype=np.float32)


def _default_embed() -> EmbedFn:
    from src.rag.embedder import embed_texts
    return embed_texts


def index_engagement(engagement_id: str, *, chunks: Optional[list[Chunk]] = None,
                     embed_fn: Optional[EmbedFn] = None,
                     conn: Optional[sqlite3.Connection] = None,
                     base_dir: str = "./data/engagements") -> int:
    """(Re)build the intel index for an engagement. Full replace: existing rows for the
    engagement are cleared, then the current chunks are embedded and inserted. Returns
    the number of chunks indexed."""
    embed = embed_fn or _default_embed()

    def _run(c: sqlite3.Connection) -> int:
        items = chunks if chunks is not None else ingest_engagement(engagement_id, conn=c, base_dir=base_dir)
        if not items:
            c.execute("DELETE FROM intel_chunks WHERE engagement_id=?", (engagement_id,))
            return 0
        # Embed BEFORE opening the write transaction. Embedding is multi-second CPU work, and
        # SQLite (WAL) has a single writer: holding the write lock across the embed serializes
        # every other writer — other reindexes AND unrelated audit-log/findings inserts — which
        # then wait out busy_timeout and fail under load. Vectors first, then a brief lock window.
        vecs = embed([ch.text for ch in items])
        now = _now()
        c.execute("DELETE FROM intel_chunks WHERE engagement_id=?", (engagement_id,))
        c.executemany(
            "INSERT INTO intel_chunks "
            "(engagement_id, source, host, kind, text, ref, embedding, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            [(ch.engagement_id, ch.source, ch.host, ch.kind, ch.text, ch.ref,
              _to_blob(vecs[i]), now) for i, ch in enumerate(items)],
        )
        log.info("intel index: %d chunks for engagement %s", len(items), engagement_id)
        return len(items)

    if conn is not None:
        return _run(conn)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c)


def sync_engagement(engagement_id: str, *, embed_fn: Optional[EmbedFn] = None,
                    conn: Optional[sqlite3.Connection] = None,
                    base_dir: str = "./data/engagements") -> dict:
    """Incrementally reconcile the index with the engagement's current intel.

    Dedups on `ref`: chunks whose ref is new or whose text changed are (re)embedded;
    chunks whose ref no longer exists are dropped. Only changed text is embedded — the
    expensive step — so this is cheap to call on every scan-finish / parse event.
    Returns {"total", "updated", "removed"}."""
    embed = embed_fn or _default_embed()

    def _run(c: sqlite3.Connection) -> dict:
        items = ingest_engagement(engagement_id, conn=c, base_dir=base_dir)
        existing = {r["ref"]: r["text"] for r in c.execute(
            "SELECT ref, text FROM intel_chunks WHERE engagement_id=?", (engagement_id,))}
        current_refs = set()
        changed: list[Chunk] = []
        for ch in items:
            current_refs.add(ch.ref)
            if existing.get(ch.ref) != ch.text:   # new ref, or same ref with new text
                changed.append(ch)
        stale = [ref for ref in existing if ref not in current_refs]

        # Embed the changed chunks BEFORE touching the write lock (see index_engagement): the
        # embed is the expensive step and must not be held across SQLite's single WAL writer.
        vecs = embed([ch.text for ch in changed]) if changed else None
        now = _now()

        if stale:
            c.executemany("DELETE FROM intel_chunks WHERE engagement_id=? AND ref=?",
                          [(engagement_id, ref) for ref in stale])
        if changed:
            c.executemany("DELETE FROM intel_chunks WHERE engagement_id=? AND ref=?",
                          [(engagement_id, ch.ref) for ch in changed])
            c.executemany(
                "INSERT INTO intel_chunks "
                "(engagement_id, source, host, kind, text, ref, embedding, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                [(ch.engagement_id, ch.source, ch.host, ch.kind, ch.text, ch.ref,
                  _to_blob(vecs[i]), now) for i, ch in enumerate(changed)],
            )
        log.info("intel sync %s: %d total, %d updated, %d removed",
                 engagement_id, len(items), len(changed), len(stale))
        return {"total": len(items), "updated": len(changed), "removed": len(stale)}

    if conn is not None:
        return _run(conn)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c)


# Fire-and-forget background reindex so scan/parse triggers never block on embedding.
# One worker per engagement at a time; a request that arrives mid-run coalesces into a
# single rerun so the latest data always gets indexed without piling up threads.
_reindex_lock = threading.Lock()
_reindex_inflight: set[str] = set()
_reindex_pending: set[str] = set()


def _spawn_reindex(engagement_id: str, base_dir: str) -> None:
    def _work() -> None:
        try:
            sync_engagement(engagement_id, base_dir=base_dir)
        except Exception:
            log.warning("intel reindex failed for %s", engagement_id, exc_info=True)
        finally:
            with _reindex_lock:
                _reindex_inflight.discard(engagement_id)
                rerun = engagement_id in _reindex_pending
                _reindex_pending.discard(engagement_id)
                if rerun:
                    _reindex_inflight.add(engagement_id)
            if rerun:
                _spawn_reindex(engagement_id, base_dir)

    threading.Thread(target=_work, daemon=True,
                     name=f"intel-reindex-{engagement_id[:8]}").start()


# Set at startup by the isolated embedder self-test (src.rag.embedder.run_embedder_selftest,
# wired in main.lifespan). None = not yet tested (treated as healthy, e.g. in unit tests that
# inject an embed_fn); False = the embedder crashed/OOM'd its probe and must not be loaded here.
_embedder_health: Optional[bool] = None


def set_embedder_health(ok: Optional[bool]) -> None:
    """Record the isolated embedder self-test verdict. Passing False makes
    intel_rag_disabled() return True, so an embedder that natively crashes on this host
    (no-AVX SIGILL, OOM-kill) is skipped instead of taking down the server mid-chat."""
    global _embedder_health
    _embedder_health = ok


def intel_rag_disabled() -> bool:
    """Kill switch for the local embedder. Disabled when HANNIBAL_DISABLE_INTEL_RAG=1 is set,
    or when the startup self-test found the embedder can't run on this host (fastembed/
    onnxruntime SIGILL on a no-AVX VM, or OOM-kill) — OSINT, reports and chat keep working;
    only intel search goes dark."""
    if os.getenv("HANNIBAL_DISABLE_INTEL_RAG") == "1":
        return True
    return _embedder_health is False


def schedule_reindex(engagement_id: str, base_dir: str = "./data/engagements") -> bool:
    """Trigger a background incremental reindex. Non-blocking, best-effort. Returns True
    if a worker was started now, False if one was already running (a rerun is queued)."""
    if intel_rag_disabled():
        return False
    with _reindex_lock:
        if engagement_id in _reindex_inflight:
            _reindex_pending.add(engagement_id)
            return False
        _reindex_inflight.add(engagement_id)
    _spawn_reindex(engagement_id, base_dir)
    return True


# Source tables whose newest row, compared to the index's newest chunk, tells us whether the
# intel index has fallen behind (ADR 0009). ISO-8601 timestamps compare correctly as strings.
_SOURCE_MTIMES = (
    ("active_funnel_nodes", "updated_at"),
    ("findings", "created_at"),
    ("osint_findings", "created_at"),
    ("audit_log", "timestamp"),
)


def _source_max_mtime(conn: sqlite3.Connection, engagement_id: str) -> str:
    best = ""
    for table, col in _SOURCE_MTIMES:
        try:
            row = conn.execute(
                f"SELECT MAX({col}) FROM {table} WHERE engagement_id=?", (engagement_id,),
            ).fetchone()
        except _DB_ERR:   # driver-agnostic (stdlib OR sqlcipher3) — see src.database
            continue
        v = row[0] if row else None
        if v and v > best:
            best = v
    return best


def _index_max_mtime(conn: sqlite3.Connection, engagement_id: str) -> str:
    row = conn.execute(
        "SELECT MAX(updated_at) FROM intel_chunks WHERE engagement_id=?", (engagement_id,),
    ).fetchone()
    return (row[0] or "") if row else ""


def index_is_stale(engagement_id: str, conn: Optional[sqlite3.Connection] = None) -> bool:
    """True when a source table has a row newer than the newest indexed chunk — i.e. the index
    is behind and a semantic query would miss recent data. An empty index with any source data
    counts as stale (needs a first build)."""
    def _run(c: sqlite3.Connection) -> bool:
        return _source_max_mtime(c, engagement_id) > _index_max_mtime(c, engagement_id)
    if conn is not None:
        return _run(conn)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c)


def retrieve_fresh(engagement_id: str, query: str, top_k: int = 8, *,
                   embed_fn: Optional[EmbedFn] = None,
                   conn: Optional[sqlite3.Connection] = None,
                   base_dir: str = "./data/engagements") -> list[Retrieved]:
    """retrieve(), but first bring the index up to date if it is behind (ADR 0009). The sync is
    incremental (only changed chunks re-embed), so this is cheap when already fresh and bounded
    when not. When the embedder is disabled the sync is skipped and retrieve() returns whatever
    is indexed (the caller stamps staleness)."""
    def _run(c: sqlite3.Connection, owns: bool) -> list[Retrieved]:
        if not intel_rag_disabled() and index_is_stale(engagement_id, conn=c):
            try:
                sync_engagement(engagement_id, embed_fn=embed_fn, conn=c, base_dir=base_dir)
            except Exception:
                log.warning("freshness sync failed for %s", engagement_id, exc_info=True)
                if owns:
                    try: c.rollback()
                    except Exception: pass
            else:
                # Commit the sync's writes NOW so the WAL single-writer lock is released
                # before retrieve()'s multi-second query embed — holding it across the
                # embed serializes every other writer into busy_timeout (audit M11). Only
                # when we own the connection; a caller-supplied conn manages its own txn.
                if owns:
                    try: c.commit()
                    except Exception: pass
        return retrieve(engagement_id, query, top_k, embed_fn=embed_fn, conn=c)
    if conn is not None:
        return _run(conn, owns=False)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c, owns=True)


# A chunk whose host is named verbatim in the query gets this added to its cosine score.
# Rationale (grounding audit, 2026-07-30): a host-specific question ("what tech is on
# portal.example?") was losing that host's own funnel chunk out of the top-K to sibling
# hosts + weaker cert/subfinder mentions. Cosine hits run ~0.2–0.6, so +0.5 reliably lifts
# the explicitly-named host's records to the top without silencing genuine semantic matches.
_HOST_MATCH_BOOST = 0.5


# ── retrieval matrix cache ──────────────────────────────────────────────────────
# Building the cosine matrix reads every chunk's embedding blob and np.vstacks them — O(N) DB I/O
# plus a full copy on EVERY query. Cache the assembled matrix per engagement, keyed by a cheap
# (row count, MAX(id)) token. intel_chunks is DELETE+INSERT only (index_engagement/sync_engagement
# never UPDATE a row in place) and id is AUTOINCREMENT (never reused), so any content change
# re-inserts rows with strictly larger ids: MAX(id) advances on every insert and COUNT(*) changes
# on every delete. The token thus flips on any real change — monotonically, clock-independently,
# and across processes — so retrieve() rebuilds on its own with no explicit invalidation, and a
# future multi-worker deploy stays correct. (If an in-place UPDATE of intel_chunks is ever added,
# put MAX(updated_at) back in the token.) Bounded (LRU); sized for the few engagements a session
# actively queries — beyond that it degrades to the pre-cache cost, never worse in correctness.
_MATRIX_CACHE: "OrderedDict[str, tuple]" = OrderedDict()
_MATRIX_CACHE_LOCK = threading.Lock()
_MATRIX_CACHE_MAX = 6


def _cache_token(c: sqlite3.Connection, engagement_id: str) -> tuple[int, int]:
    # A bare aggregate (no GROUP BY) always returns exactly one row — (0, None) for an empty match.
    row = c.execute(
        "SELECT COUNT(*), MAX(id) FROM intel_chunks WHERE engagement_id=?",
        (engagement_id,),
    ).fetchone()
    return (int(row[0] or 0), int(row[1] or 0))


def _store_matrix_cache(engagement_id: str, entry: tuple) -> None:
    """Insert/replace a cache entry (LRU, bounded). `entry` is (token, matrix, meta); matrix and
    meta are None for the negative-cache sentinel that marks a degraded (mixed-dim) index by token."""
    with _MATRIX_CACHE_LOCK:
        _MATRIX_CACHE[engagement_id] = entry
        _MATRIX_CACHE.move_to_end(engagement_id)
        while len(_MATRIX_CACHE) > _MATRIX_CACHE_MAX:
            _MATRIX_CACHE.popitem(last=False)   # evict least-recently-used


def _drop_matrix_cache(engagement_id: Optional[str] = None) -> None:
    """Invalidate the retrieval matrix cache — one engagement, or all when None. Correctness
    rests on the token in retrieve(); this is the write paths' immediate drop (and a test hook)."""
    with _MATRIX_CACHE_LOCK:
        if engagement_id is None:
            _MATRIX_CACHE.clear()
        else:
            _MATRIX_CACHE.pop(engagement_id, None)


def retrieve(engagement_id: str, query: str, top_k: int = 8, *,
             embed_fn: Optional[EmbedFn] = None,
             conn: Optional[sqlite3.Connection] = None) -> list[Retrieved]:
    """Top-K most relevant chunks for `query` within an engagement, by cosine
    similarity. Returns [] when the engagement has no index or an empty query."""
    if not (query or "").strip():
        return []
    embed = embed_fn or _default_embed()

    def _run(c: sqlite3.Connection) -> list[Retrieved]:
        token = _cache_token(c, engagement_id)
        if token[0] == 0:                     # empty index — nothing to retrieve; evict any lingering entry
            _drop_matrix_cache(engagement_id)
            return []
        with _MATRIX_CACHE_LOCK:
            hit = _MATRIX_CACHE.get(engagement_id)
            if hit is not None and hit[0] == token:
                _MATRIX_CACHE.move_to_end(engagement_id)   # LRU touch
                matrix, meta = hit[1], hit[2]
            else:
                hit = None
        if hit is not None:
            if matrix is None:                # cached 'degraded index' sentinel — skip the O(N) rescan
                return []
        else:
            rows = c.execute(
                "SELECT source, host, kind, text, ref, embedding FROM intel_chunks "
                "WHERE engagement_id=?", (engagement_id,),
            ).fetchall()
            if not rows:
                return []
            vecs = [_from_blob(r["embedding"]) for r in rows]
            # After an embed-model / dimension change, sync re-embeds only CHANGED chunks, so
            # stored vectors can have mixed lengths — np.vstack would raise ValueError and break
            # ALL retrieval until a manual full reindex. Negative-cache the degraded state by token
            # so repeated queries don't re-read every blob until a reindex flips the token. Audit L5.
            dim0 = vecs[0].shape[0]
            if any(v.shape[0] != dim0 for v in vecs):
                log.warning("intel retrieve: mixed embedding dims in index (model changed?) "
                            "— full reindex needed; skipping retrieval")
                _store_matrix_cache(engagement_id, (token, None, None))
                return []
            matrix = np.vstack(vecs)
            # Keep only the fields the result/boost need — NOT the embedding blob (it lives in
            # the matrix), so the cache doesn't double-store the vectors.
            meta = [{"source": r["source"], "host": r["host"], "kind": r["kind"],
                     "text": r["text"], "ref": r["ref"]} for r in rows]
            _store_matrix_cache(engagement_id, (token, matrix, meta))
        q = np.asarray(embed([query])[0], dtype=np.float32)
        if q.shape[0] != matrix.shape[1]:
            log.warning("intel retrieve: query dim %d != index dim %d — reindex needed",
                        q.shape[0], matrix.shape[1])
            return []
        scores = matrix @ q  # cosine (both L2-normalized); a fresh array — the cached matrix is never mutated
        # Host-aware boost: lift any chunk whose host is named verbatim in the query, keeping
        # only the MOST SPECIFIC matches — a host that is itself a substring of another matched
        # host is dropped, so naming a subdomain ("portal.example") doesn't also boost its apex
        # domain's generic chunks. Empty/short hosts are skipped.
        q_lower = (query or "").lower()
        matched = {(m["host"] or "").strip().lower() for m in meta}
        matched = {h for h in matched if len(h) >= 4 and h in q_lower}
        maximal = {h for h in matched if not any(h != o and h in o for o in matched)}
        if maximal:
            for i, m in enumerate(meta):
                if (m["host"] or "").strip().lower() in maximal:
                    scores[i] += _HOST_MATCH_BOOST
        k = min(top_k, len(meta))
        top = np.argpartition(-scores, k - 1)[:k]
        top = top[np.argsort(-scores[top])]
        return [
            Retrieved(source=meta[i]["source"], host=meta[i]["host"] or "",
                      kind=meta[i]["kind"] or "", text=meta[i]["text"],
                      ref=meta[i]["ref"] or "", score=float(scores[i]))
            for i in top
        ]

    if conn is not None:
        return _run(conn)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c)


def index_size(engagement_id: str, conn: Optional[sqlite3.Connection] = None) -> int:
    """Number of indexed chunks for an engagement."""
    def _run(c: sqlite3.Connection) -> int:
        return c.execute(
            "SELECT COUNT(*) FROM intel_chunks WHERE engagement_id=?", (engagement_id,),
        ).fetchone()[0]
    if conn is not None:
        return _run(conn)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c)
