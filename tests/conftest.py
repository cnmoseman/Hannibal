"""Test-suite bootstrap.

The local-API auth layer (audit Critical #1) enforces a loopback Host header and an
hb_auth token cookie on every /api request. The ~2000-test suite predates it and
builds TestClients that send neither, so we disable auth for the whole suite by
setting the env kill-switch AT IMPORT TIME — before any test imports src.main and
create_app() wires the middleware (_auth_active is read per-request, but the value
must already be set when the first request runs). test_api_auth.py re-enables it
per-test via monkeypatch to exercise the contract.
"""
import os

os.environ["HANNIBAL_API_AUTH"] = "off"

# ── At-rest encryption: force OFF for the whole suite ─────────────────────────
# Encryption arming is detected purely by salt files existing under the real ./data dir
# (secrets._DB_SALT / _FILE_SALT). On a machine whose live install has been migrated to
# encrypted-at-rest, those salts sit in the working tree, which flips the entire suite into
# "encrypted, vault-locked": every DB init fails closed with DatabaseLocked and every
# plaintext-expecting artifact/screenshot test reads back ciphertext. The suite predates
# encryption and covers the plaintext + explicitly-armed (tmp-dir) paths, so pin the two
# arming detectors at a throwaway ABSOLUTE location where no salt exists — CWD-independent,
# unlike the relative ./data default. Tests that exercise encryption monkeypatch these back
# to their own tmp_path and restore to these values, so their isolation is unchanged.
import tempfile as _tempfile
from pathlib import Path as _Path

from src.safeguards import secrets as _secrets

_NOENC_DIR = _Path(_tempfile.mkdtemp(prefix="hannibal-test-noenc-"))
_secrets._DB_SALT = _NOENC_DIR / ".db_salt"
_secrets._FILE_SALT = _NOENC_DIR / ".file_salt"
# The DEK/KEK recovery feature adds data/.vault_keys — a vault created after that feature drops one
# in the working tree, which would flip the suite into the DEK scheme (and, worse, initialize_vault
# would write it into the real ./data). Redirect it to the same throwaway dir as the salts so
# _is_dek_scheme() defaults False and any vault a test creates stays isolated.
_secrets._KEYS = _NOENC_DIR / ".vault_keys"

# The mkdtemp dir would otherwise leak one directory per test-suite run; drop it at exit.
import atexit as _atexit
import shutil as _shutil

_atexit.register(lambda: _shutil.rmtree(_NOENC_DIR, ignore_errors=True))

import pytest as _pytest


@_pytest.fixture(autouse=True)
def _no_stray_encryption_salts():
    """Belt-and-suspenders for the suite-wide "encryption OFF" default above.

    The arming tests (test_db_encryption / test_artifact_encryption / test_boot_wiring)
    monkeypatch _DB_SALT/_FILE_SALT to their own tmp_path and restore afterwards, so they
    never touch _NOENC_DIR. But a FUTURE test that arms encryption through the module-level
    salts WITHOUT monkeypatching would drop a real salt into the shared _NOENC_DIR, and
    because detection is pure file-existence that "armed" state would leak into every later
    test (DatabaseLocked / ciphertext readbacks). Clearing any stray salt around each test
    keeps the shared default genuinely OFF regardless of what a test does to it.
    """
    _db, _file = _NOENC_DIR / ".db_salt", _NOENC_DIR / ".file_salt"
    _keys = _NOENC_DIR / ".vault_keys"
    for _s in (_db, _file, _keys):
        _s.unlink(missing_ok=True)
    yield
    for _s in (_db, _file, _keys):
        _s.unlink(missing_ok=True)


@_pytest.fixture(autouse=True)
def _reset_intel_matrix_cache():
    """The intel retrieval matrix cache (src.rag.store._MATRIX_CACHE) is a module global. Clear it
    around every test so a cached (engagement -> matrix) from one test can't leak into another and
    make outcomes order-dependent (e.g. under pytest-randomly)."""
    from src.rag import store as _store
    _store._drop_matrix_cache()
    yield
    _store._drop_matrix_cache()
