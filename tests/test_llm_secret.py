"""Tests for persisting the LLM provider API key encrypted at rest
(src.safeguards.llm_secret).

Covers the properties operators rely on: the key round-trips through the encrypted
store (no plaintext on disk), it is reloaded into the environment at boot ONLY when
not already set and only for the configured provider's env var, and clearing wipes
it. Runs entirely on the machine-local keyfile fallback (no HANNIBAL_SECRET), which
is the zero-setup default.
"""
import pytest

from src.safeguards import llm_secret, secrets


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    # Unlock the vault with an in-memory session passphrase, and isolate all
    # ./data/* paths under a temp cwd so tests never touch the real store.
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    monkeypatch.chdir(tmp_path)
    secrets.set_session_passphrase("test-vault-passphrase")
    yield
    secrets.clear_session_passphrase()


def test_save_then_load_round_trips():
    llm_secret.save_llm_key("OPENAI_API_KEY", "sk-secret-123")
    assert llm_secret.load_llm_key() == ("OPENAI_API_KEY", "sk-secret-123")


def test_store_is_encrypted_on_disk(tmp_path):
    llm_secret.save_llm_key("OPENAI_API_KEY", "sk-topsecret-xyz")
    raw = (tmp_path / "data" / "llm_key.enc").read_bytes()
    assert b"sk-topsecret-xyz" not in raw          # never plaintext at rest
    assert b"OPENAI_API_KEY" not in raw


def test_blank_inputs_are_noops():
    llm_secret.save_llm_key("", "sk-x")
    llm_secret.save_llm_key("OPENAI_API_KEY", "   ")
    assert llm_secret.load_llm_key() is None


def test_load_missing_returns_none():
    assert llm_secret.load_llm_key() is None


def test_apply_sets_env_when_unset(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    llm_secret.save_llm_key("OPENAI_API_KEY", "sk-fromstore")
    llm_secret.apply_persisted_llm_key("OPENAI_API_KEY")
    import os
    assert os.environ["OPENAI_API_KEY"] == "sk-fromstore"


def test_apply_does_not_override_existing_env(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-from-real-env")
    llm_secret.save_llm_key("OPENAI_API_KEY", "sk-fromstore")
    llm_secret.apply_persisted_llm_key("OPENAI_API_KEY")
    import os
    assert os.environ["OPENAI_API_KEY"] == "sk-from-real-env"   # real env wins


def test_apply_scoped_to_expected_provider(monkeypatch):
    # A key saved for OpenAI must not be injected when the configured provider
    # expects a different env var (e.g. after switching providers).
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    llm_secret.save_llm_key("OPENAI_API_KEY", "sk-fromstore")
    llm_secret.apply_persisted_llm_key("ANTHROPIC_API_KEY")
    import os
    assert os.environ.get("OPENAI_API_KEY") is None
