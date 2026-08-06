"""openai_compatible provider: opt-in TLS-verification skip for self-signed local
endpoints (e.g. an Ollama box behind a self-signed HTTPS proxy). Default stays secure."""
import httpx
import langchain_openai

from src.config import AppConfig, LLMConfig
from src.llm import provider as provider_mod


def _cfg(**llm) -> AppConfig:
    return AppConfig(llm=LLMConfig(**llm))


def _patch_chatopenai(monkeypatch, captured: dict):
    def _factory(**kwargs):
        captured.clear()
        captured.update(kwargs)
        return object()
    monkeypatch.setattr(langchain_openai, "ChatOpenAI", _factory)


def test_verify_ssl_false_injects_insecure_http_clients(monkeypatch):
    captured: dict = {}
    _patch_chatopenai(monkeypatch, captured)

    provider_mod.get_chat_model(_cfg(
        provider="openai_compatible", model="llama2",
        base_url="https://10.0.0.5/v1", verify_ssl=False))

    # Both sync and async paths must get a cert-verification-disabled client.
    assert isinstance(captured.get("http_client"), httpx.Client)
    assert isinstance(captured.get("http_async_client"), httpx.AsyncClient)


def test_verify_ssl_default_true_uses_no_custom_client(monkeypatch):
    captured: dict = {}
    _patch_chatopenai(monkeypatch, captured)

    provider_mod.get_chat_model(_cfg(
        provider="openai_compatible", model="llama2",
        base_url="https://10.0.0.5/v1"))

    # Secure by default: no custom (insecure) client is passed.
    assert "http_client" not in captured
    assert "http_async_client" not in captured
