"""Tests for credential encryption-at-rest (src/safeguards/secrets) and the
breach.py read/migrate path.

Guards the properties that justify shipping it: a round-trip preserves the
credentials, it fails CLOSED on a missing/wrong passphrase (never silently
emitting plaintext), and a legacy plaintext credentials.json is migrated to the
encrypted store with the plaintext removed.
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


@pytest.fixture
def secret_env(monkeypatch):
    monkeypatch.setenv("HANNIBAL_SECRET", "correct horse battery staple")


def test_round_trip(secret_env):
    blob = secrets.encrypt(SAMPLE)
    assert secrets.decrypt(blob) == SAMPLE


def test_envelope_is_not_plaintext(secret_env):
    blob = secrets.encrypt(SAMPLE)
    # No raw key value should appear in the on-disk bytes.
    assert b"deadbeef" not in blob
    assert secrets.is_encrypted_envelope(blob.decode())
    assert not secrets.is_encrypted_envelope(json.dumps(SAMPLE))


def test_fresh_salt_each_write(secret_env):
    assert secrets.encrypt(SAMPLE) != secrets.encrypt(SAMPLE)


def test_missing_secret_fails_closed(monkeypatch):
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
    # Re-reading now goes through the encrypted path.
    assert breach._load_creds() == SAMPLE


def test_load_without_secret_keeps_plaintext(monkeypatch, tmp_path):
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
    assert plain.exists()            # NOT migrated without a secret
    assert not enc.exists()
