"""Audit M5: PATCH /api/settings/llm must not let api_key_env name an arbitrary
process env var. os.environ[api_key_env] = secret was previously reachable with any
name (PATH, LD_PRELOAD, HTTPS_PROXY, …), poisoning spawned tool subprocesses."""
import os

import yaml
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api.routes.settings as settings_mod
from src.api.routes.settings import router
from src.safeguards.llm_secret import is_safe_env_name


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


@pytest.mark.parametrize("name", [
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY",
    "GEMINI_API_KEY", "MY_PROVIDER_TOKEN",
])
def test_provider_key_names_accepted(name):
    assert is_safe_env_name(name)


@pytest.mark.parametrize("name", [
    "PATH", "LD_PRELOAD", "PYTHONPATH", "HTTPS_PROXY", "HTTP_PROXY", "NODE_OPTIONS",
    "HOME", "anthropic_api_key", "", "API_KEY_INJECT; rm -rf", "LD_PRELOAD_KEYX",
])
def test_dangerous_names_rejected(name):
    # LD_PRELOAD_KEYX is intentionally near-miss: ends in 'X' not KEY/TOKEN.
    assert not is_safe_env_name(name)


def test_patch_rejects_unsafe_api_key_env_in_payload(tmp_path, monkeypatch):
    cfgfile = tmp_path / "config.yaml"
    cfgfile.write_text(yaml.safe_dump({"llm": {"provider": "openai", "model": "gpt"}}))
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)
    monkeypatch.delenv("LD_PRELOAD", raising=False)

    r = _client().patch("/api/settings/llm",
                        json={"api_key_env": "LD_PRELOAD", "api_key": "/tmp/evil.so"})
    assert r.status_code == 422
    assert "LD_PRELOAD" not in os.environ  # env was never poisoned


def test_patch_rejects_unsafe_env_sourced_from_config(tmp_path, monkeypatch):
    # A pre-existing poisoned config.yaml must still be refused at the write site,
    # even though the request body carries no api_key_env to validate.
    cfgfile = tmp_path / "config.yaml"
    cfgfile.write_text(yaml.safe_dump({"llm": {"provider": "openai", "api_key_env": "PATH"}}))
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)
    original_path = os.environ.get("PATH")

    r = _client().patch("/api/settings/llm", json={"api_key": "attacker"})
    assert r.status_code == 422
    assert os.environ.get("PATH") == original_path  # PATH untouched


def test_patch_allows_blank_api_key_env_for_keyless_provider(tmp_path, monkeypatch):
    # A keyless provider (e.g. claude_code) clears api_key_env with "" — must not 422.
    cfgfile = tmp_path / "config.yaml"
    cfgfile.write_text(yaml.safe_dump({"llm": {"provider": "openai"}}))
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)

    r = _client().patch("/api/settings/llm", json={"provider": "claude_code", "api_key_env": ""})
    assert r.status_code == 200


def test_patch_accepts_valid_provider_key(tmp_path, monkeypatch):
    cfgfile = tmp_path / "config.yaml"
    cfgfile.write_text(yaml.safe_dump({"llm": {"provider": "openai", "model": "gpt"}}))
    monkeypatch.setattr(settings_mod, "_CONFIG_PATH", cfgfile)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    try:
        r = _client().patch("/api/settings/llm",
                            json={"api_key_env": "OPENAI_API_KEY", "api_key": "sk-test-123"})
        assert r.status_code == 200
        assert os.environ.get("OPENAI_API_KEY") == "sk-test-123"
        written = yaml.safe_load(cfgfile.read_text())
        assert written["llm"]["api_key_env"] == "OPENAI_API_KEY"
    finally:
        os.environ.pop("OPENAI_API_KEY", None)
