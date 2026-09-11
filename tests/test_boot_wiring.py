"""Boot-wiring for at-rest DB encryption (Commit 2).

Covers the latch/arm/gate layer that makes the dormant SQLCipher core from Commit 1 usable:
  * secrets.db_locked() — the precise gate (encrypted AND locked), so a plaintext install never
    freezes for lack of a passphrase.
  * bootstrap.can_bootstrap / maybe_arm_encryption / post_unlock_bootstrap / checkpoint_on_lock /
    establish_headless_vault / boot_database.
  * the DatabaseLocked -> 503 {"code":"vault_locked"} exception handler wired in create_app.

Every armed-path test goes through the enc_env fixture (monkeypatches the salt + verifier + DB path
into tmp) so a real ./data/.db_salt is NEVER written — arming it process-wide would break the rest
of the suite (see tests/test_db_encryption.py).
"""
import asyncio
import os
import sqlite3 as _std
import types

import pytest

from src import bootstrap
from src import database
from src.database import DatabaseLocked
from src.safeguards import secrets


@pytest.fixture
def enc_env(tmp_path, monkeypatch):
    """Point the vault salt + verifier + DB at a temp dir and reset in-memory crypto state.

    CRITICAL: also redirect bootstrap.load_config so _bootstrap_db_sync's init_db(cfg.database.path)
    targets the tmp DB. Patching only database._db_path is NOT enough — init_db overwrites that
    global from the config path, so without this a bootstrap test would run init_db (and, when
    armed, the plaintext->encrypted migration) against the REAL configured hannibal.db."""
    monkeypatch.setattr(secrets, "_DB_SALT", tmp_path / ".db_salt")
    monkeypatch.setattr(secrets, "_VERIFIER", tmp_path / ".vault_check")
    # Isolate the artifact/audit salt too: arm_and_prime + the unlock route now co-arm file
    # encryption, which would otherwise write the REAL ./data/.file_salt and arm it process-wide.
    monkeypatch.setattr(secrets, "_FILE_SALT", tmp_path / ".file_salt")
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    monkeypatch.delenv("HANNIBAL_DISABLE_DB_ENCRYPTION", raising=False)
    secrets.clear_session_passphrase()
    db = tmp_path / "hannibal.db"
    monkeypatch.setattr(database, "_db_path", str(db))
    fake_cfg = types.SimpleNamespace(database=types.SimpleNamespace(path=str(db)))
    monkeypatch.setattr(bootstrap, "load_config", lambda: fake_cfg)
    yield tmp_path, db
    secrets.clear_session_passphrase()


def _fake_app():
    return types.SimpleNamespace(state=types.SimpleNamespace())


# ── secrets.db_locked() — the guard condition used by the loops + boot gate ────────────────────
def test_db_locked_false_for_plaintext(enc_env):
    # No salt => plaintext install => never "locked", even with no passphrase (today's behavior).
    assert not secrets.db_encryption_enabled()
    assert secrets.db_locked() is False


def test_db_locked_true_only_when_encrypted_and_locked(enc_env):
    secrets.initialize_vault("correct horse")
    secrets.enable_db_encryption()
    secrets.clear_session_passphrase()          # encrypted + locked
    assert secrets.db_locked() is True
    secrets.unlock("correct horse")             # encrypted + unlocked
    assert secrets.db_locked() is False


# ── can_bootstrap mirrors db_locked ───────────────────────────────────────────────────────────
def test_can_bootstrap_plaintext(enc_env):
    assert bootstrap.can_bootstrap() is True     # plaintext, no passphrase


def test_can_bootstrap_encrypted_gates_on_unlock(enc_env):
    secrets.initialize_vault("pwpwpwpw")
    secrets.enable_db_encryption()
    secrets.clear_session_passphrase()
    assert bootstrap.can_bootstrap() is False
    secrets.unlock("pwpwpwpw")
    assert bootstrap.can_bootstrap() is True


# ── maybe_arm_encryption (encrypt-by-default) ─────────────────────────────────────────────────
def test_arm_encryption_arms(enc_env):
    secrets.initialize_vault("pwpwpwpw")
    assert not secrets.db_encryption_enabled()
    assert bootstrap.maybe_arm_encryption() is True   # armed
    assert secrets.db_encryption_enabled()            # salt written


def test_arm_respects_optout(enc_env, monkeypatch):
    monkeypatch.setenv("HANNIBAL_DISABLE_DB_ENCRYPTION", "1")
    secrets.initialize_vault("pwpwpwpw")
    assert bootstrap.maybe_arm_encryption() is False
    assert secrets.db_encryption_enabled() is False   # stayed plaintext


def test_arm_noop_when_already_enabled(enc_env):
    secrets.initialize_vault("pwpwpwpw")
    assert bootstrap.maybe_arm_encryption() is True
    assert bootstrap.maybe_arm_encryption() is False  # already armed; idempotent
    assert secrets.db_encryption_enabled()


# ── post_unlock_bootstrap — one-time DB init + seed, idempotent ────────────────────────────────
def test_post_unlock_bootstrap_inits_and_seeds_plaintext(enc_env):
    app = _fake_app()
    asyncio.run(bootstrap.post_unlock_bootstrap(app))
    assert app.state.db_ready is True
    # _seed_if_empty ran => the sample engagement exists, and get_conn works (plaintext).
    with database.get_conn() as conn:
        n = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
    assert n >= 1


def test_post_unlock_bootstrap_idempotent(enc_env):
    app = _fake_app()
    asyncio.run(bootstrap.post_unlock_bootstrap(app))
    with database.get_conn() as conn:
        first = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
    asyncio.run(bootstrap.post_unlock_bootstrap(app))   # second call is a no-op via db_ready
    with database.get_conn() as conn:
        second = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
    assert first == second


def test_post_unlock_bootstrap_armed_creates_encrypted_db(enc_env):
    _tmp, db = enc_env
    secrets.initialize_vault("pwpwpwpw")
    assert bootstrap.maybe_arm_encryption() is True   # arm before bootstrap => fresh encrypted DB
    secrets.set_db_key()
    app = _fake_app()
    asyncio.run(bootstrap.post_unlock_bootstrap(app))
    assert app.state.db_ready is True
    # The file exists and is NOT readable as plaintext (it's SQLCipher-encrypted).
    assert db.exists()
    with pytest.raises(Exception):
        _std.connect(str(db)).execute("SELECT count(*) FROM sqlite_master").fetchone()


def test_arm_migrates_existing_plaintext_data(enc_env):
    """The migrate-keep-data path: an EXISTING plaintext DB with rows becomes encrypted in place,
    and the rows survive (this is what protects the live 5-engagement store)."""
    _tmp, db = enc_env

    # 1) Build a PLAINTEXT store (encryption off) and put a marker engagement in it.
    bootstrap.run_init_db()
    assert not secrets.db_encryption_enabled()
    with database.get_conn() as conn:
        conn.execute(
            """INSERT INTO engagements (id, name, description, scope_json, status, created_at, updated_at)
               VALUES ('keepme', 'KeepMe', '', '{}', 'active', 't', 't')""")
    assert _std.connect(str(db)).execute("SELECT count(*) FROM sqlite_master").fetchone()  # plaintext

    # 2) Arm + migrate in place.
    secrets.initialize_vault("pwpwpwpw")
    assert bootstrap.maybe_arm_encryption() is True
    secrets.set_db_key()
    bootstrap.run_init_db()   # runs _migrate_plaintext_if_needed

    # 3) The file is now encrypted (unreadable as plaintext) AND the row survived.
    with pytest.raises(Exception):
        _std.connect(str(db)).execute("SELECT count(*) FROM sqlite_master").fetchone()
    with database.get_conn() as conn:
        row = conn.execute("SELECT name FROM engagements WHERE id='keepme'").fetchone()
    assert row is not None and row[0] == "KeepMe"


# ── checkpoint_on_lock — best-effort, no-op off/plaintext ──────────────────────────────────────
def test_checkpoint_on_lock_noop_plaintext(enc_env):
    bootstrap.checkpoint_on_lock()               # no salt, no passphrase => returns cleanly


# ── DatabaseLocked -> 503 handler wired in create_app ─────────────────────────────────────────
def test_create_app_registers_locked_handler():
    from src.main import app
    assert DatabaseLocked in app.exception_handlers


def test_data_route_returns_503_when_locked(enc_env):
    from fastapi.testclient import TestClient
    from src.main import app

    # Arm + lock: db_encryption_enabled True, no passphrase => get_conn fails closed.
    secrets.initialize_vault("pwpwpwpw")
    secrets.enable_db_encryption()
    secrets.clear_session_passphrase()
    assert secrets.db_locked() is True

    with TestClient(app) as client:              # boots locked (bootstrap deferred)
        resp = client.get("/api/engagements/")
    assert resp.status_code == 503
    assert resp.json() == {"detail": "locked", "code": "vault_locked"}


# ── establish_headless_vault — HANNIBAL_SECRET boot path (fail-closed on wrong secret) ──────────
def test_headless_creates_fresh_vault(enc_env, monkeypatch):
    monkeypatch.setenv("HANNIBAL_SECRET", "boot-pass")
    assert not secrets.is_initialized()
    bootstrap.establish_headless_vault()
    assert secrets.is_initialized() and secrets.secret_available()


def test_headless_validates_existing_correct_secret(enc_env, monkeypatch):
    secrets.initialize_vault("rightright")
    secrets.clear_session_passphrase()
    monkeypatch.setenv("HANNIBAL_SECRET", "rightright")
    bootstrap.establish_headless_vault()
    assert secrets.secret_available()


def test_headless_wrong_secret_fails_closed(enc_env, monkeypatch):
    secrets.initialize_vault("rightright")
    secrets.clear_session_passphrase()
    monkeypatch.setenv("HANNIBAL_SECRET", "wrong")
    bootstrap.establish_headless_vault()
    # Must NOT be unlocked, and the bad env value must be dropped so downstream gates don't see it.
    assert secrets.secret_available() is False
    assert "HANNIBAL_SECRET" not in os.environ


def test_boot_database_wrong_secret_on_encrypted_stays_locked(enc_env, monkeypatch):
    # Existing ENCRYPTED install + wrong HANNIBAL_SECRET must boot LOCKED, not brick/crash.
    secrets.initialize_vault("rightright")
    secrets.enable_db_encryption()
    secrets.clear_session_passphrase()
    monkeypatch.setenv("HANNIBAL_SECRET", "wrong")
    app = _fake_app()
    asyncio.run(bootstrap.boot_database(app, allow_headless=True))
    assert getattr(app.state, "db_ready", False) is False   # stayed locked, no bootstrap
    assert secrets.db_locked() is True


# ── driver-missing: never arm (would brick the store) ──────────────────────────────────────────
def test_arm_refused_when_sqlcipher_driver_missing(enc_env, monkeypatch):
    monkeypatch.setattr(database, "_cipher", None)
    secrets.initialize_vault("pwpwpwpw")
    assert bootstrap.maybe_arm_encryption() is False
    assert secrets.db_encryption_enabled() is False


# ── rollback after a failed arm ────────────────────────────────────────────────────────────────
def test_rollback_removes_salt_when_db_still_plaintext(enc_env):
    bootstrap.run_init_db()                       # create a plaintext DB
    secrets.initialize_vault("pwpwpwpw")
    assert bootstrap.maybe_arm_encryption() is True
    bootstrap.rollback_arm_if_safe()              # DB never migrated -> safe to disarm
    assert secrets.db_encryption_enabled() is False


def test_rollback_keeps_salt_when_db_already_encrypted(enc_env):
    secrets.initialize_vault("pwpwpwpw")
    bootstrap.maybe_arm_encryption()
    secrets.set_db_key()
    bootstrap.run_init_db()                        # DB is now encrypted
    bootstrap.rollback_arm_if_safe()              # must NOT strand the encrypted file
    assert secrets.db_encryption_enabled() is True


# ── migration window: get_conn fails CLOSED (503), not open (500) ──────────────────────────────
def test_get_conn_fails_closed_during_migration(enc_env, monkeypatch):
    secrets.initialize_vault("pwpwpwpw")
    secrets.enable_db_encryption()
    secrets.set_db_key()
    monkeypatch.setattr(database, "_migrating", True)   # simulate the in-place migration window
    with pytest.raises(DatabaseLocked):
        with database.get_conn():
            pass


# ── loop guard: scheduler skips its tick while the vault is locked ─────────────────────────────
def test_scheduler_loop_skips_tick_when_db_locked(monkeypatch):
    import src.scheduler as sched
    monkeypatch.setattr(sched.secrets, "db_locked", lambda: True)
    monkeypatch.setattr(sched, "scheduler_disabled", lambda: False)

    def _must_not_run():
        raise AssertionError("due_schedules must not run while the vault is locked")
    monkeypatch.setattr(sched, "due_schedules", _must_not_run)

    hits = {"n": 0}
    async def _sleep_then_cancel(_):
        hits["n"] += 1
        raise asyncio.CancelledError
    monkeypatch.setattr(sched.asyncio, "sleep", _sleep_then_cancel)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(sched.scheduler_loop(poll_secs=1))
    assert hits["n"] == 1     # it slept on the guard branch instead of calling due_schedules


# ── route-level: encrypted unlock arms + recovers from 503 ─────────────────────────────────────
def test_route_encrypted_unlock_recovers_from_503(enc_env):
    from fastapi.testclient import TestClient
    from src.main import app

    secrets.initialize_vault("pwpwpwpw")
    secrets.enable_db_encryption()
    secrets.clear_session_passphrase()            # armed + locked -> boots locked
    with TestClient(app) as client:
        assert client.get("/api/engagements/").status_code == 503
        r = client.post("/api/settings/vault/unlock", json={"passphrase": "pwpwpwpw"})
        assert r.status_code == 200 and r.json()["unlocked"] is True
        assert client.get("/api/engagements/").status_code == 200   # DB reachable after unlock
