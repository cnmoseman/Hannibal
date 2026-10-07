"""POST /api/settings/llm/test — quick "is the model connected?" probe.

The model is stubbed; the endpoint must never raise, returning every failure as
ok=false with a readable error so the UI can render it inline.
"""
from fastapi import FastAPI
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage

import src.llm.provider as prov
from src.api.routes.settings import router


class _OkModel:
    async def ainvoke(self, msgs):
        return AIMessage(content="OK")


class _BoomModel:
    async def ainvoke(self, msgs):
        raise ConnectionError("Connection refused to 10.0.0.5:443")


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_llm_test_reports_success(monkeypatch):
    monkeypatch.setattr(prov, "get_chat_model", lambda *a, **k: _OkModel())
    body = _client().post("/api/settings/llm/test").json()
    assert body["ok"] is True
    assert "OK" in body["reply"]
    assert body["latency_ms"] is not None
    assert body["provider"] and body["model"]      # echoed from config


def test_llm_test_reports_connection_failure(monkeypatch):
    monkeypatch.setattr(prov, "get_chat_model", lambda *a, **k: _BoomModel())
    body = _client().post("/api/settings/llm/test").json()
    assert body["ok"] is False
    assert "refused" in body["error"].lower()
    assert body["reply"] is None


def test_llm_test_reports_build_failure(monkeypatch):
    def _boom(*a, **k):
        raise ValueError("Unknown LLM provider 'nope'")
    monkeypatch.setattr(prov, "get_chat_model", _boom)
    body = _client().post("/api/settings/llm/test").json()
    assert body["ok"] is False
    assert "provider" in body["error"].lower()


def test_llm_test_redacts_api_key_in_error(monkeypatch):
    # A provider exception that embeds the API key in the request URL (e.g. Gemini's
    # ?key=…) must be scrubbed before it reaches the client / UI.
    class _KeyLeak:
        async def ainvoke(self, msgs):
            raise RuntimeError(
                "400 Bad Request for url https://generativelanguage.googleapis.com/"
                "v1beta/models/x:generateContent?key=AIzaSyFAKEKEY123")

    monkeypatch.setattr(prov, "get_chat_model", lambda *a, **k: _KeyLeak())
    body = _client().post("/api/settings/llm/test").json()
    assert body["ok"] is False
    assert "AIzaSyFAKEKEY123" not in body["error"]      # key gone
    assert "key=***" in body["error"]                   # masked, context kept
