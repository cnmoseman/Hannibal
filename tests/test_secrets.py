"""Tests for credential encryption-at-rest with per-session unlock
(src.safeguards.secrets) and the breach.py read/migrate path.

Guards the properties that justify shipping it: a round-trip preserves the
credentials, it fails CLOSED when the vault is locked (no passphrase) — never
silently emitting plaintext — a wrong passphrase is rejected, the verifier-backed
unlock validates a candidate passphrase, and a legacy plaintext credentials.json
is migrated to the encrypted store only when unlocked.
"""
import importlib
import json

import pytest

from src.safeguards import secrets

SAMPLE = {
    "dehashed_api_key": "abc123==",
    "hunter_api_key": "deadbeef",
    "virustotal_api_key": "0f0f0f",
}


@pytest.fixture(autouse=True)
def _clean_session():
    # The in-memory session passphrase is process-global; isolate every test.
    secrets.clear_session_passphrase()
    yield
    secrets.clear_session_passphrase()


@pytest.fixture
def secret_env(monkeypatch):
    monkeypatch.setenv("HANNIBAL_SECRET", "correct horse battery staple")


def test_round_trip(secret_env):
    blob = secrets.encrypt(SAMPLE)
    assert secrets.decrypt(blob) == SAMPLE


def test_envelope_is_not_plaintext(secret_env):
    blob = secrets.encrypt(SAMPLE)
    assert b"deadbeef" not in blob
    assert secrets.is_encrypted_envelope(blob.decode())
    assert not secrets.is_encrypted_envelope(json.dumps(SAMPLE))


def test_fresh_salt_each_write(secret_env):
    assert secrets.encrypt(SAMPLE) != secrets.encrypt(SAMPLE)


def test_locked_fails_closed(monkeypatch):
    # No HANNIBAL_SECRET and no session passphrase → cannot encrypt (never plaintext).
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    assert secrets.secret_available() is False
    with pytest.raises(secrets.SecretsError):
        secrets.encrypt(SAMPLE)


def test_wrong_passphrase_fails_closed(monkeypatch):
    monkeypatch.setenv("HANNIBAL_SECRET", "right")
    blob = secrets.encrypt(SAMPLE)
    monkeypatch.setenv("HANNIBAL_SECRET", "wrong")
    with pytest.raises(secrets.SecretsError):
        secrets.decrypt(blob)


def test_session_passphrase_unlocks(monkeypatch):
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    secrets.set_session_passphrase("in-memory pw")
    assert secrets.secret_available() is True
    blob = secrets.encrypt(SAMPLE)
    assert secrets.decrypt(blob) == SAMPLE

    secrets.clear_session_passphrase()          # locking disables (de)crypt
    assert secrets.secret_available() is False
    with pytest.raises(secrets.SecretsError):
        secrets.decrypt(blob)


def test_session_passphrase_takes_precedence(monkeypatch):
    # An in-memory session passphrase wins over HANNIBAL_SECRET env.
    monkeypatch.setenv("HANNIBAL_SECRET", "env-pw")
    secrets.set_session_passphrase("session-pw")
    blob = secrets.encrypt(SAMPLE)              # encrypted under session-pw
    secrets.clear_session_passphrase()          # now only env-pw is in effect
    with pytest.raises(secrets.SecretsError):
        secrets.decrypt(blob)                   # env-pw != session-pw


def test_vault_initialize_and_unlock(monkeypatch, tmp_path):
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    monkeypatch.chdir(tmp_path)
    assert secrets.is_initialized() is False

    secrets.initialize_vault("hunter2x")
    assert secrets.is_initialized() is True
    assert secrets.secret_available() is True
    assert (tmp_path / "data" / ".vault_check").exists()

    secrets.clear_session_passphrase()          # lock
    assert secrets.secret_available() is False
    secrets.unlock("hunter2x")                   # unlock with correct passphrase
    assert secrets.secret_available() is True


def test_vault_unlock_wrong_passphrase(monkeypatch, tmp_path):
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    monkeypatch.chdir(tmp_path)
    secrets.initialize_vault("right-pw")
    secrets.clear_session_passphrase()
    with pytest.raises(secrets.SecretsError):
        secrets.unlock("wrong-pw")
    assert secrets.secret_available() is False   # still locked after a bad attempt


def test_migration_encrypts_in_place(monkeypatch, tmp_path):
    monkeypatch.setenv("HANNIBAL_SECRET", "pw")
    import src.osint.breach as breach
    importlib.reload(breach)
    plain = tmp_path / "credentials.json"
    enc = tmp_path / "credentials.json.enc"
    monkeypatch.setattr(breach, "_CREDS_FILE", plain)
    monkeypatch.setattr(breach, "_CREDS_ENC", enc)
    plain.write_text(json.dumps(SAMPLE))

    loaded = breach._load_creds()

    assert loaded == SAMPLE
    assert enc.exists(), "encrypted store should be created"
    assert not plain.exists(), "plaintext should be removed after migration"
    assert breach._load_creds() == SAMPLE


def test_load_while_locked_keeps_plaintext(monkeypatch, tmp_path):
    # Vault locked → a legacy plaintext store is still readable but NOT migrated
    # (we never encrypt without a passphrase, and never destroy the only copy).
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    import src.osint.breach as breach
    importlib.reload(breach)
    plain = tmp_path / "credentials.json"
    enc = tmp_path / "credentials.json.enc"
    monkeypatch.setattr(breach, "_CREDS_FILE", plain)
    monkeypatch.setattr(breach, "_CREDS_ENC", enc)
    plain.write_text(json.dumps(SAMPLE))

    loaded = breach._load_creds()

    assert loaded == SAMPLE          # still readable
    assert plain.exists()            # NOT migrated while locked
    assert not enc.exists()
