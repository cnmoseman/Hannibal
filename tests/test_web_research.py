"""Tests for the chat's web Research mode: the retrieval engine (search + fetch,
mocked httpx) and the graph routing into the research node (stubbed LLM)."""
import asyncio
import json

import pytest

import src.database as db
import src.agents.graph as graph
from src.agents.graph import run_graph
from src.osint import web_research as wr


class _FakeResp:
    def __init__(self, *, json_data=None, text="", headers=None):
        self._json = json_data
        self.text = text
        self.headers = headers or {}

    def raise_for_status(self):
        pass

    def json(self):
        return self._json


# ── retrieval: search ────────────────────────────────────────────────────────────

def test_web_search_uses_serpapi_when_keyed(monkeypatch):
    monkeypatch.setattr(wr, "_serpapi_key", lambda: "KEY123")
    captured = {}

    def fake_get(url, params=None, timeout=None):
        captured["url"] = url
        captured["q"] = params["q"]
        return _FakeResp(json_data={"organic_results": [
            {"title": "CVE-2024-1", "link": "https://nvd.example/1", "snippet": "rce"},
            {"title": "Advisory", "link": "https://vendor.example/a", "snippet": "patch"},
        ]})

    monkeypatch.setattr(wr.httpx, "get", fake_get)
    out = wr.web_search("confluence cve", num=5)
    assert captured["url"] == wr._SERPAPI_URL and captured["q"] == "confluence cve"
    assert [r["link"] for r in out] == ["https://nvd.example/1", "https://vendor.example/a"]


def test_web_search_falls_back_to_ddg_without_key(monkeypatch):
    monkeypatch.setattr(wr, "_serpapi_key", lambda: "")
    html = (
        '<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fx">'
        'Example <b>Title</b></a>'
        '<a class="result__snippet">A snippet here</a>'
        '<a class="result__a" href="https://direct.example/y">Direct</a>'
    )
    monkeypatch.setattr(wr.httpx, "post", lambda *a, **k: _FakeResp(text=html))
    out = wr.web_search("anything", num=5)
    assert out[0]["link"] == "https://example.com/x"      # uddg redirect unwrapped
    assert out[0]["title"] == "Example Title"             # tags stripped
    assert out[0]["snippet"] == "A snippet here"
    assert out[1]["link"] == "https://direct.example/y"   # direct href kept


def test_web_search_returns_empty_on_total_failure(monkeypatch):
    monkeypatch.setattr(wr, "_serpapi_key", lambda: "")
    def boom(*a, **k):
        raise RuntimeError("network down")
    monkeypatch.setattr(wr.httpx, "post", boom)
    assert wr.web_search("x") == []


# ── retrieval: fetch + extract ───────────────────────────────────────────────────

def test_html_to_text_strips_scripts_and_tags():
    html = "<html><head><style>x{}</style></head><body><script>bad()</script><p>Hello <b>world</b></p></body></html>"
    text = wr._html_to_text(html)
    assert "Hello world" in text
    assert "bad()" not in text and "x{}" not in text


def test_fetch_readable_skips_non_html(monkeypatch):
    monkeypatch.setattr(wr.httpx, "get",
                        lambda *a, **k: _FakeResp(text="\x00bin", headers={"content-type": "image/png"}))
    assert wr.fetch_readable("https://e/x") == ""


def test_research_assembles_sources(monkeypatch):
    monkeypatch.setattr(wr, "web_search", lambda q, n=6: [
        {"title": "T1", "link": "https://a/1", "snippet": "s1"},
        {"title": "T2", "link": "https://a/2", "snippet": "s2"},
    ])
    monkeypatch.setattr(wr, "fetch_readable", lambda url, max_chars=3000: f"text of {url}")
    data = wr.research("q", fetch_k=2)
    assert [s["n"] for s in data["sources"]] == [1, 2]
    assert data["sources"][0]["text"] == "text of https://a/1"


# ── graph routing into the research node (stubbed LLM + retrieval) ───────────────

class _StubModel:
    captured_system = ""

    def invoke(self, messages):
        _StubModel.captured_system = messages[0].content
        return type("R", (), {"content": "Confluence has CVE-2024-1 [1]."})()


@pytest.fixture
def eng_db(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','E',?, 'active','now','now')", (json.dumps({"ips": ["10.0.0.5"]}),))
    return "e1"


@pytest.fixture
def stub(monkeypatch):
    monkeypatch.setattr(graph, "get_chat_model", lambda *a, **k: _StubModel())
    monkeypatch.setattr(wr, "research", lambda q, **k: {
        "query": q, "results": [], "sources": [
            {"n": 1, "title": "NVD", "url": "https://nvd.example/1", "snippet": "rce", "text": "details"},
        ]})
    graph._compiled_graph = None
    yield
    graph._compiled_graph = None


def test_research_mode_routes_and_cites(eng_db, stub):
    resp = asyncio.run(run_graph(
        user_message="latest confluence cves", engagement_id=eng_db,
        scope={"ips": ["10.0.0.5"]}, target_list=["10.0.0.5"], mode="research"))
    assert "CVE-2024-1 [1]" in resp                     # synthesized cited answer
    assert "Sources:" in resp and "https://nvd.example/1" in resp  # cited source is listed
    assert "research assistant" in _StubModel.captured_system.lower()   # RESEARCH_SYSTEM used


def test_inline_slash_research_trigger(eng_db, stub):
    # Even in command mode, a "/research …" prefix forces the research node.
    resp = asyncio.run(run_graph(
        user_message="/research apache struts rce", engagement_id=eng_db,
        scope={"ips": ["10.0.0.5"]}, target_list=["10.0.0.5"], mode="command"))
    assert "Sources:" in resp


def test_research_answers_from_knowledge_when_sources_irrelevant(eng_db, monkeypatch):
    """The reported bug: web search returned off-topic pages (Progressive insurance for a
    'snapshot id' question). The assistant must answer from its own knowledge and NOT dump the
    irrelevant results as a Sources list."""
    class _Knows:
        def invoke(self, messages):                     # answers from knowledge, cites nothing
            return type("R", (), {"content":
                "A snapshot ID names a point-in-time copy — e.g. an AWS EBS snap-0abc123def."})()
    monkeypatch.setattr(graph, "get_chat_model", lambda *a, **k: _Knows())
    monkeypatch.setattr(wr, "research", lambda q, **k: {"query": q, "results": [], "sources": [
        {"n": 1, "title": "Progressive Snapshot FAQ", "url": "https://progressive.example/faq",
         "snippet": "car monitoring", "text": "auto insurance program"}]})
    graph._compiled_graph = None
    resp = asyncio.run(run_graph(
        user_message="what's a snapshot id?", engagement_id=eng_db,
        scope={"ips": ["10.0.0.5"]}, target_list=["10.0.0.5"], mode="research"))
    graph._compiled_graph = None
    assert "snapshot ID" in resp                         # answered from knowledge
    assert "Sources:" not in resp                        # no source list for uncited results
    assert "progressive.example" not in resp             # the off-topic page is not surfaced


def test_research_survives_search_failure(eng_db, monkeypatch):
    """A failed web search must not block the answer — research degrades to answering from knowledge."""
    class _Knows:
        def invoke(self, messages):
            return type("R", (), {"content": "Here is what I know about that."})()
    monkeypatch.setattr(graph, "get_chat_model", lambda *a, **k: _Knows())
    monkeypatch.setattr(wr, "research", lambda q, **k: (_ for _ in ()).throw(RuntimeError("network down")))
    graph._compiled_graph = None
    resp = asyncio.run(run_graph(
        user_message="explain kerberoasting", engagement_id=eng_db,
        scope={"ips": ["10.0.0.5"]}, target_list=["10.0.0.5"], mode="research"))
    graph._compiled_graph = None
    assert "what I know" in resp and "Sources:" not in resp
