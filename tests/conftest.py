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
