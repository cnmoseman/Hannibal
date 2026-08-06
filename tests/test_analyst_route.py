"""Engagement Intel RAG slice 4 — the chat analyst path (retrieval-grounded answers)."""
import pytest
from langchain_core.messages import HumanMessage

from src.agents import graph
from src.rag.store import Retrieved


# ── router auto-detection ─────────────────────────────────────────────────────

@pytest.mark.parametrize("query", [
    "what are the open ports?",
    "list the subdomains we found",
    "any exposed rdp?",
    "which hosts have smb open",       # no port number + service qualifier → semantic, not exact
    "show me the emails",
    "did we find any credentials",
    "what hosts are alive",
])
def test_data_questions_route_to_analyst(query):
    assert graph._deterministic_route(query) == "analyst"


@pytest.mark.parametrize("query", [
    "how many findings are critical",   # exact count over the findings table
    "how many alive hosts do we have",  # exact count over the funnel
    "which hosts have port 8080 open",  # exact, filtered by a real port number
])
def test_countable_questions_route_to_structured(query):
    # Enumerable/countable questions take the live-SQL structured path, not semantic top-k
    # (ADR 0007/0009) — so counts are exact and never disagree with a follow-up list.
    assert graph._deterministic_route(query) == "structured"


@pytest.mark.parametrize("query,expected", [
    ("what is passive osint", "direct"),         # definitional, no collection phrase
    ("explain kerberoasting", "direct"),
    ("scan 10.0.0.5 for open ports", "recon"),   # action, not a data lookup
    ("what should i do next", "advisor"),         # situational wins
])
def test_non_analyst_questions_stay_put(query, expected):
    assert graph._deterministic_route(query) == expected


# ── intel block formatting ────────────────────────────────────────────────────

def test_format_intel_empty():
    assert graph._format_intel([]) == ""


def test_format_intel_renders_chunks():
    block = graph._format_intel([
        Retrieved("osint", "web01", "open_ports", "RDP 3389 open on web01", "r1", 0.9),
        Retrieved("command", "", "command", "$ nmap -sV example.com", "r2", 0.7),
    ])
    assert "ENGAGEMENT INTEL" in block
    assert "[osint/open_ports] (web01) RDP 3389 open on web01" in block
    assert "[command] $ nmap -sV example.com" in block


# ── analyst node grounds the model on retrieved intel ─────────────────────────

class _FakeResp:
    def __init__(self, content):
        self.content = content


class _FakeModel:
    def __init__(self, captured):
        self._captured = captured

    def invoke(self, messages):
        self._captured["system"] = messages[0].content
        return _FakeResp("web01 has RDP (3389) exposed — see the finding.")


def test_analyst_node_injects_retrieved_intel(monkeypatch):
    chunks = [Retrieved("osint", "web01", "open_ports", "RDP 3389 open on web01", "r1", 0.9)]
    monkeypatch.setattr("src.rag.store.retrieve_fresh", lambda eid, q, top_k=8, **kw: chunks)
    captured: dict = {}
    monkeypatch.setattr(graph, "get_chat_model", lambda: _FakeModel(captured))
    monkeypatch.setattr(graph, "format_attack_context", lambda: "")
    monkeypatch.setattr(graph, "_build_context_block", lambda s: "[CTX]")

    state = {"messages": [HumanMessage(content="any exposed rdp?")], "engagement_id": "e1"}
    out = graph.analyst_node(state)

    assert out["next_agent"] == "compose"
    assert out["specialist_output"].startswith("web01 has RDP")
    # The model was grounded on the retrieved intel + the analyst instructions.
    assert "RDP 3389 open on web01" in captured["system"]
    assert "---ENGAGEMENT INTEL (retrieved" in captured["system"]  # the retrieved block, not just the prompt
    assert "Intel Analyst" in captured["system"]


def test_analyst_node_survives_retrieval_failure(monkeypatch):
    def _boom(eid, q, top_k=8, **kw):
        raise RuntimeError("no index")
    monkeypatch.setattr("src.rag.store.retrieve_fresh", _boom)
    captured: dict = {}
    monkeypatch.setattr(graph, "get_chat_model", lambda: _FakeModel(captured))
    monkeypatch.setattr(graph, "format_attack_context", lambda: "")
    monkeypatch.setattr(graph, "_build_context_block", lambda s: "[CTX]")

    state = {"messages": [HumanMessage(content="what hosts are alive")], "engagement_id": "e1"}
    out = graph.analyst_node(state)
    # Falls back to the context block alone — still answers, no retrieved-intel block.
    assert out["next_agent"] == "compose"
    assert "---ENGAGEMENT INTEL (retrieved" not in captured["system"]


# ── graph wiring ──────────────────────────────────────────────────────────────

def test_graph_compiles_with_analyst():
    compiled = graph.build_graph().compile()
    assert compiled is not None
