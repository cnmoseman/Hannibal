"""hannibal.db at-rest encryption (SQLCipher). The crypto core is DORMANT until enabled:
with no salt, get_conn/init_db behave exactly as before (plaintext). Once enabled, the DB is
keyed from the passphrase, locking fails closed, and a legacy plaintext DB migrates in place.
"""
from __future__ import annotations

import sqlite3 as _std   # the STDLIB driver — used to prove a keyed file is unreadable plaintext

import pytest

from src import database
from src.database import DatabaseLocked
from src.safeguards import secrets


@pytest.fixture
def enc_env(tmp_path, monkeypatch):
    """Point the vault salt + DB at a temp dir and reset all in-memory crypto state per test."""
    monkeypatch.setattr(secrets, "_DB_SALT", tmp_path / ".db_salt")
    monkeypatch.setattr(secrets, "_VERIFIER", tmp_path / ".vault_check")
    secrets.clear_session_passphrase()          # drops passphrase + cached db key
    db = tmp_path / "hannibal.db"
    monkeypatch.setattr(database, "_db_path", str(db))
    yield tmp_path, db
    secrets.clear_session_passphrase()


def _plaintext_readable(path) -> bool:
    try:
        _std.connect(str(path)).execute("SELECT count(*) FROM sqlite_master").fetchone()
        return True
    except Exception:
        return False


# ── default (encryption off) is unchanged ────────────────────────────────────
def test_disabled_by_default_is_plaintext(enc_env):
    tmp, db = enc_env
    assert secrets.db_encryption_enabled() is False
    database.init_db(str(db))
    with database.get_conn() as c:              # no passphrase needed, no DatabaseLocked
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e','n','{}','active','now','now')")
    assert _plaintext_readable(db)              # a plain SQLite file, as before


# ── enabled: keyed, fail-closed, unreadable without the key ───────────────────
def test_enabled_encrypts_and_locks(enc_env):
    tmp, db = enc_env
    secrets.initialize_vault("correct horse")   # sets passphrase + verifier
    secrets.enable_db_encryption()              # creates the salt → encryption ON
    assert secrets.db_encryption_enabled()
    database.init_db(str(db))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e','n','{}','active','now','now')")
    # The file is real ciphertext — the stdlib driver cannot read it.
    assert not _plaintext_readable(db)
    # Locking the vault makes every open fail closed.
    secrets.clear_session_passphrase()
    with pytest.raises(DatabaseLocked):
        with database.get_conn():
            pass
    # Re-unlocking restores access and the row is intact.
    secrets.unlock("correct horse")
    with database.get_conn() as c:
        assert c.execute("SELECT id FROM engagements").fetchone()[0] == "e"


def test_wrong_passphrase_cannot_read(enc_env):
    tmp, db = enc_env
    secrets.initialize_vault("right-pass")
    secrets.enable_db_encryption()
    database.init_db(str(db))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e','n','{}','active','now','now')")
    # Swap in a different passphrase (bypassing the verifier) → wrong key → open fails.
    secrets.set_session_passphrase("wrong-pass")
    with pytest.raises(database.DatabaseError):
        with database.get_conn() as c:
            c.execute("SELECT * FROM engagements").fetchall()


def test_integrity_error_is_driver_agnostic(enc_env):
    # A duplicate PK on a KEYED (sqlcipher3) connection raises sqlcipher3.IntegrityError, which is a
    # DIFFERENT class from stdlib's — the union exported by src.database must still catch it, or the
    # concurrent-create dedup (engagement.py) would 500 once the DB is encrypted.
    tmp, db = enc_env
    secrets.initialize_vault("pwpwpwpw"); secrets.enable_db_encryption()
    database.init_db(str(db))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e','n','{}','a','t','t')")
    with pytest.raises(database.IntegrityError):
        with database.get_conn() as c:
            c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                      "VALUES ('e','dup','{}','a','t','t')")


def test_migration_recovers_interrupted_final_swap(enc_env):
    # Simulate a crash AFTER the plaintext was moved aside but BEFORE the final swap: the main file
    # is gone and a complete keyed copy sits at .enc.tmp. init_db must finish the swap, not boot empty.
    import os, shutil
    tmp, db = enc_env
    secrets.initialize_vault("pwpwpwpw"); secrets.enable_db_encryption()
    database.init_db(str(db))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('k','n','{}','a','t','t')")
    shutil.move(str(db), str(db) + ".enc.tmp")          # main gone, keyed copy at .enc.tmp
    assert not os.path.exists(str(db))
    database.init_db(str(db))                            # recovers the swap
    with database.get_conn() as c:
        assert c.execute("SELECT id FROM engagements WHERE id='k'").fetchone()[0] == "k"


def test_enable_requires_established_vault(enc_env):
    # A stray/copied .db_salt can't arm encryption on a DB with no passphrase.
    with pytest.raises(secrets.SecretsError):
        secrets.enable_db_encryption()


# ── migration: a legacy plaintext DB is encrypted in place on init ────────────
def test_migrates_legacy_plaintext(enc_env):
    tmp, db = enc_env
    # Seed a PLAINTEXT db (as an existing install would have) directly with the stdlib driver.
    c = _std.connect(str(db))
    c.executescript("CREATE TABLE engagements(id TEXT, name TEXT); "
                    "INSERT INTO engagements VALUES ('keep','me');")
    c.commit(); c.close()
    assert _plaintext_readable(db)

    secrets.initialize_vault("pw123456")
    secrets.enable_db_encryption()
    database.init_db(str(db))                   # triggers _migrate_plaintext_if_needed

    assert (tmp / "hannibal.db.pre-encrypt.bak").exists()   # old plaintext kept aside
    assert not _plaintext_readable(db)                      # file is now encrypted
    with database.get_conn() as c:                          # and the data survived
        assert c.execute("SELECT name FROM engagements WHERE id='keep'").fetchone()[0] == "me"


def test_init_locked_raises(enc_env):
    tmp, db = enc_env
    secrets.initialize_vault("pwpwpwpw")
    secrets.enable_db_encryption()
    secrets.clear_session_passphrase()          # enabled but locked
    with pytest.raises(DatabaseLocked):
        database.init_db(str(db))


def test_db_key_is_stable_and_passphrase_bound(enc_env):
    tmp, db = enc_env
    secrets.initialize_vault("alpha123")
    secrets.enable_db_encryption()
    k1 = secrets.db_key_hex()
    assert k1 == secrets.db_key_hex()           # cached / stable within a session
    assert len(k1) == 64
    secrets.set_session_passphrase("beta")      # different passphrase → different key
    assert secrets.db_key_hex() != k1
