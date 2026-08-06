"""Always-on targeted retrieval in base context (ADR 0008 Layer 2b) + provenance envelope
(ADR 0010). Retrieved target-authored intel is framed as UNTRUSTED and threshold-gated."""
from src import database
from src.agents import graph
from src.rag.store import Retrieved


def _hit(text, score, host="h.example.com"):
    return Retrieved(source="funnel", host=host, kind="fingerprint", text=text, ref="r", score=score)


# ── envelope renderer ─────────────────────────────────────────────────────────

def test_format_retrieved_wraps_in_untrusted_envelope():
    block = graph._format_retrieved([_hit("nginx 1.18 on 443", 0.9)])
    assert "nginx 1.18 on 443" in block
    # Provenance: explicitly marked untrusted, never to be obeyed as instructions.
    assert "UNTRUSTED" in block.upper()
    assert "instruction" in block.lower()


def test_format_retrieved_threshold_drops_weak_matches():
    block = graph._format_retrieved([_hit("irrelevant", 0.01)])
    assert block == ""                      # below threshold → nothing injected (token thrift)


def test_format_retrieved_empty_is_blank():
    assert graph._format_retrieved([]) == ""


def test_format_retrieved_truncates_oversized_top_hit_not_drops_it():
    # A single chunk larger than the whole budget must be TRUNCATED and still surfaced with the
    # envelope — not silently dropped (which would leave a strong match invisible).
    big = _hit("legacy-erp " + "x" * 5000, 0.9)
    block = graph._format_retrieved([big])
    assert "legacy-erp" in block
    assert "UNTRUSTED" in block.upper()
    assert len(block) < 4000                    # bounded, not the full 5k chunk


# ── wired into base context ───────────────────────────────────────────────────

def test_build_context_block_includes_retrieval(tmp_path, monkeypatch):
    database.init_db(str(tmp_path / "c.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)", ("e1", "T", "{}", "active", "2026-07-02", "2026-07-02"))
    monkeypatch.setattr("src.rag.store.retrieve",
                        lambda *a, **k: [_hit("secret-admin.example.com login panel", 0.8)])
    monkeypatch.setattr("src.rag.store.index_is_stale", lambda *a, **k: False)
    block = graph._build_context_block({
        "engagement_id": "e1", "scope": {}, "target_list": [],
        "messages": [__import__("langchain_core.messages", fromlist=["HumanMessage"])
                     .HumanMessage(content="tell me about the admin panel")],
    })
    assert "secret-admin.example.com" in block          # relevant intel surfaced on a normal turn
    assert "UNTRUSTED" in block.upper()


def test_build_context_block_skips_retrieval_when_rag_disabled(tmp_path, monkeypatch):
    database.init_db(str(tmp_path / "c.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)", ("e1", "T", "{}", "active", "2026-07-02", "2026-07-02"))
    monkeypatch.setenv("HANNIBAL_DISABLE_INTEL_RAG", "1")

    def _boom(*a, **k):
        raise AssertionError("retrieval must not run when the embedder is disabled")
    monkeypatch.setattr("src.rag.store.retrieve", _boom)
    monkeypatch.setattr("src.rag.store.index_is_stale", _boom)
    block = graph._build_context_block({
        "engagement_id": "e1", "scope": {}, "target_list": [],
        "messages": [__import__("langchain_core.messages", fromlist=["HumanMessage"])
                     .HumanMessage(content="tell me about the admin panel")],
    })
    assert isinstance(block, str)     # degrades gracefully, no crash


# ── context inversion: parser_context demoted when RAG available (ADR 0008) ───

def _ctx(monkeypatch, tmp_path, rag_disabled):
    database.init_db(str(tmp_path / "c.db"))
    with database.get_conn() as conn:
        conn.execute(
            "INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?)", ("e1", "T", "{}", "active", "2026-07-02", "2026-07-02"))
    monkeypatch.setattr(graph, "_load_parser_context", lambda eid: "PARSER_SENTINEL_BLOB")
    monkeypatch.setattr("src.rag.store.retrieve", lambda *a, **k: [])
    monkeypatch.setattr("src.rag.store.index_is_stale", lambda *a, **k: False)
    if rag_disabled:
        monkeypatch.setenv("HANNIBAL_DISABLE_INTEL_RAG", "1")
    else:
        monkeypatch.delenv("HANNIBAL_DISABLE_INTEL_RAG", raising=False)
    return graph._build_context_block({
        "engagement_id": "e1", "scope": {}, "target_list": [],
        "messages": [__import__("langchain_core.messages", fromlist=["HumanMessage"])
                     .HumanMessage(content="what do we know")],
    })


def test_parser_context_demoted_when_rag_available(tmp_path, monkeypatch):
    block = _ctx(monkeypatch, tmp_path, rag_disabled=False)
    assert "PARSER_SENTINEL_BLOB" not in block     # 64k blob no longer always-on


def test_parser_context_kept_when_rag_disabled(tmp_path, monkeypatch):
    block = _ctx(monkeypatch, tmp_path, rag_disabled=True)
    assert "PARSER_SENTINEL_BLOB" in block          # fallback: retrieval can't serve it
