"""Vault unlock API: /api/settings/vault (status), /vault/unlock, /vault/lock.

First unlock CREATES the passphrase; later unlocks validate it. The passphrase is
held in memory only. Covers create → lock → wrong-passphrase → correct unlock.
"""
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src import bootstrap, database
from src.api.routes.settings import router
from src.safeguards import secrets


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    from src.safeguards import llm_secret
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)          # verifier writes under tmp/data
    # The unlock route now runs the DB bootstrap on first unlock. Keep these vault-semantics tests
    # hermetic: point the DB at tmp and keep encryption OFF, so a create-unlock never touches the
    # real store nor arms SQLCipher (encryption boot-wiring has its own tests in test_boot_wiring).
    monkeypatch.setenv("HANNIBAL_DISABLE_DB_ENCRYPTION", "1")
    db = tmp_path / "hannibal.db"
    monkeypatch.setattr(database, "_db_path", str(db))
    monkeypatch.setattr(bootstrap, "load_config",
                        lambda: types.SimpleNamespace(database=types.SimpleNamespace(path=str(db))))
    from src.api.routes import settings as _settings_mod
    secrets.clear_session_passphrase()
    llm_secret._applied_envs.clear()
    _settings_mod._vault_lockout_fails.clear()   # module-level limiter must not leak across tests
    yield
    secrets.clear_session_passphrase()
    llm_secret._applied_envs.clear()
    _settings_mod._vault_lockout_fails.clear()


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_status_uninitialized():
    r = _client().get("/api/settings/vault")
    assert r.status_code == 200
    assert r.json() == {"initialized": False, "unlocked": False}


def test_first_unlock_creates_then_lock_and_reunlock():
    c = _client()

    # First unlock CREATES the passphrase and returns the one-time recovery code.
    r = c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"})
    assert r.status_code == 200
    body = r.json()
    assert body["initialized"] is True and body["unlocked"] is True
    assert body["recovery_code"] and body["recovery_code"].startswith("HANN-")

    # Lock drops the in-memory passphrase.
    r = c.post("/api/settings/vault/lock")
    assert r.json() == {"initialized": True, "unlocked": False}

    # Wrong passphrase is rejected.
    r = c.post("/api/settings/vault/unlock", json={"passphrase": "nope"})
    assert r.status_code == 400

    # Correct passphrase unlocks again.
    r = c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"})
    assert r.status_code == 200
    assert r.json()["unlocked"] is True


def test_empty_passphrase_rejected():
    r = _client().post("/api/settings/vault/unlock", json={"passphrase": "   "})
    assert r.status_code == 400


def test_lock_revokes_vault_applied_key(monkeypatch):
    import os
    from src.safeguards import llm_secret
    c = _client()
    c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"})

    # Simulate a key the vault injected into the environment.
    os.environ["OPENAI_API_KEY"] = "sk-vaulted"
    llm_secret.mark_applied("OPENAI_API_KEY")

    r = c.post("/api/settings/vault/lock")
    assert r.json()["unlocked"] is False
    assert os.environ.get("OPENAI_API_KEY") is None   # revoked, not left usable


def test_lock_leaves_real_env_key_untouched(monkeypatch):
    import os
    c = _client()
    c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"})
    # A key from the real environment (NOT vault-applied) must survive a lock.
    os.environ["OPENAI_API_KEY"] = "sk-from-real-env"
    c.post("/api/settings/vault/lock")
    assert os.environ.get("OPENAI_API_KEY") == "sk-from-real-env"


def test_create_refused_when_orphan_encrypted_data_exists(tmp_path):
    # An encrypted store with no verifier (older build / different secret) must not be
    # orphaned by creating a fresh passphrase.
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "credentials.json.enc").write_bytes(b"opaque-ciphertext")
    r = _client().post("/api/settings/vault/unlock", json={"passphrase": "brand-new-pass"})
    assert r.status_code == 409


def test_regenerate_recovery_code_invalidates_the_old_one():
    c = _client()
    created = c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"}).json()
    old_code = created["recovery_code"]

    # Regenerate while unlocked → a fresh code, different from the first.
    r = c.post("/api/settings/vault/regenerate-recovery-code")
    assert r.status_code == 200
    new_code = r.json()["recovery_code"]
    assert new_code and new_code.startswith("HANN-") and new_code != old_code

    c.post("/api/settings/vault/lock")
    # The OLD code no longer recovers; the NEW one does.
    assert c.post("/api/settings/vault/recover", json={"recovery_code": old_code}).status_code == 400
    r = c.post("/api/settings/vault/recover", json={"recovery_code": new_code})
    assert r.status_code == 200 and r.json()["unlocked"] is True


def test_regenerate_recovery_code_requires_unlocked():
    c = _client()
    c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"})
    c.post("/api/settings/vault/lock")
    assert c.post("/api/settings/vault/regenerate-recovery-code").status_code == 409


def test_unlock_lockout_does_not_block_recovery():
    c = _client()
    created = c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"}).json()
    code = created["recovery_code"]
    c.post("/api/settings/vault/lock")

    # Exhaust the /vault/unlock lockout bucket with wrong passphrases.
    for _ in range(6):
        c.post("/api/settings/vault/unlock", json={"passphrase": "wrong-passphrase"})
    assert c.post("/api/settings/vault/unlock", json={"passphrase": "s3cr3t-phrase"}).status_code == 429

    # Recovery uses a SEPARATE bucket, so it is NOT locked out by the failed unlocks.
    r = c.post("/api/settings/vault/recover", json={"recovery_code": code})
    assert r.status_code == 200 and r.json()["unlocked"] is True
