"""Encryption-at-rest for stored API credentials, unlocked by a per-session passphrase.

Credentials (OSINT keys, the LLM API key) are encrypted with Fernet
(AES-128-CBC + HMAC) using a key derived from the operator's passphrase.

Passphrase model — PER-SESSION UNLOCK:
  • The passphrase is held IN MEMORY for the process lifetime only; it is NEVER
    written to disk. The operator supplies it by unlocking through the API
    (`set_session_passphrase` / `unlock`), or — for headless/CI use — via the
    `HANNIBAL_SECRET` env var.
  • With no passphrase in effect, encryption/decryption FAIL CLOSED (SecretsError).
    There is no on-disk key and no plaintext fallback.
  • A small verifier file (`data/.vault_check`) holds a known marker encrypted
    under the passphrase, so a wrong passphrase is detected on unlock and the same
    passphrase is required to unlock across restarts.

Crypto:
  • Key = scrypt(passphrase, per-file random salt); a fresh salt per write.
  • On-disk envelope: {"v":1,"salt":<b64>,"ct":<b64>} — salt travels with the
    ciphertext so decrypt can re-derive the key.

`load_dotenv()` runs on import so `HANNIBAL_SECRET` (and OSINT `*_API_KEY`
fallbacks) are populated from `.env` for headless runs.
"""
from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

load_dotenv()

_SECRET_ENV = "HANNIBAL_SECRET"
_ENVELOPE_VERSION = 1
_SALT_BYTES = 16
# scrypt work factors (RFC 7914 interactive-login range; ~tens of ms to derive).
_SCRYPT_N = 2 ** 15
_SCRYPT_R = 8
_SCRYPT_P = 1

# Verifier: a known marker encrypted under the passphrase. Lets unlock validate a
# candidate passphrase and enforces the same passphrase across restarts.
_VERIFIER = Path("./data/.vault_check")
_VERIFIER_MARKER = "hannibal-vault-v1"

# In-memory, per-process passphrase set by unlocking. NEVER persisted to disk.
_session_passphrase: Optional[str] = None

# ── Database encryption (SQLCipher) ───────────────────────────────────────────
# When `data/.db_salt` exists, hannibal.db is a SQLCipher-encrypted store keyed by a raw key
# derived from the SAME operator passphrase (one passphrase, two derived keys: the per-file Fernet
# key for credential blobs, and this stable-salt raw key for the whole DB). The salt is stable (not
# per-write) so every fresh connection re-derives the identical key. The derived 64-hex key is
# CACHED in memory (scrypt is ~tens of ms — far too slow to run on every get_conn) and dropped on
# lock. The DB key never touches disk; only the salt does.
_DB_SALT = Path("./data/.db_salt")
_db_key_hex_cache: Optional[str] = None

# ── Artifact / audit-line encryption (Fernet) ─────────────────────────────────
# The files that live OUTSIDE the DB — engagement markdown (parser_context.md, memory.md),
# gowitness screenshots, and the append-only audit.log — are encrypted with Fernet under a key
# derived from the SAME operator passphrase via a STABLE salt (`data/.file_salt`), cached like the
# DB key (scrypt is deliberately slow, so we never re-derive per file/line). A stable key is safe
# here because Fernet embeds a fresh random IV in every token, so many messages under one key never
# reuse an IV. The key never touches disk; only the salt does.
_FILE_SALT = Path("./data/.file_salt")
_file_key_cache: Optional[bytes] = None


class SecretsError(RuntimeError):
    """Raised when encryption/decryption can't proceed (locked/missing/incorrect passphrase)."""


# ── Session passphrase (in-memory) ───────────────────────────────────────────
def set_session_passphrase(passphrase: str) -> None:
    """Hold `passphrase` in memory for this process. Empty clears it."""
    global _session_passphrase
    _session_passphrase = (passphrase or "").strip() or None
    clear_db_key()     # a new passphrase invalidates any cached DB key; re-derived on next use
    clear_file_key()   # and the cached artifact/audit file key


def clear_session_passphrase() -> None:
    """Lock the vault: drop the in-memory passphrase (and the cached DB + file keys)."""
    global _session_passphrase
    _session_passphrase = None
    clear_db_key()
    clear_file_key()


def _current_passphrase() -> Optional[str]:
    """The passphrase in effect: in-memory session unlock, else HANNIBAL_SECRET env."""
    if _session_passphrase:
        return _session_passphrase
    env = (os.environ.get(_SECRET_ENV) or "").strip()
    return env or None


def secret_available() -> bool:
    """True when a passphrase is in effect (session unlock or HANNIBAL_SECRET env),
    i.e. the vault is unlocked and encryption/decryption can proceed."""
    return _current_passphrase() is not None


def _passphrase() -> str:
    pw = _current_passphrase()
    if not pw:
        raise SecretsError(
            f"Vault is locked — unlock with the operator passphrase or set {_SECRET_ENV}."
        )
    return pw


# ── Database encryption key (SQLCipher raw key derived from the passphrase) ────
def db_encryption_enabled() -> bool:
    """True once hannibal.db has been switched to a SQLCipher-encrypted store (the salt exists).
    When False, the DB is plaintext and get_conn/init_db behave exactly as before encryption."""
    return _DB_SALT.exists()


def db_locked() -> bool:
    """True only when the DB is ENCRYPTED (salt present) AND the vault is locked — i.e. the state
    in which get_conn/init_db fail closed with DatabaseLocked. False for a plaintext install (no
    salt), which needs no passphrase, so boot/loops keep working exactly as before encryption."""
    return db_encryption_enabled() and not secret_available()


def enable_db_encryption() -> None:
    """Create the stable DB-encryption salt (idempotent, 0600). After this, hannibal.db is keyed
    by db_key_hex() and a passphrase is required to open it. Tied to the one-passphrase invariant:
    refuses to arm encryption unless the vault verifier exists, so a stray salt can't brick a DB
    that has no established passphrase."""
    if _DB_SALT.exists():
        return
    if not is_initialized():
        raise SecretsError("cannot enable DB encryption before a vault passphrase is established")
    _DB_SALT.parent.mkdir(parents=True, exist_ok=True)
    _DB_SALT.write_bytes(os.urandom(_SALT_BYTES))
    try:
        _DB_SALT.chmod(stat.S_IRUSR | stat.S_IWUSR)   # 0600; best-effort on non-POSIX
    except OSError:
        pass


def disable_db_encryption() -> None:
    """Remove the DB-encryption salt so the store reverts to plaintext handling. ONLY for rolling
    back an arm that failed before the DB was actually encrypted (e.g. the sqlcipher3 driver is
    missing, or the in-place migration raised) — never call it on an already-migrated encrypted DB,
    which would then be unreadable. Drops the cached key too."""
    try:
        _DB_SALT.unlink()
    except FileNotFoundError:
        pass
    clear_db_key()


def db_key_hex() -> str:
    """The 64-hex SQLCipher raw key = scrypt(passphrase, stable db-salt). Cached in memory after
    the first derive (scrypt is deliberately slow); fail-closed when the vault is locked."""
    global _db_key_hex_cache
    if _db_key_hex_cache:
        return _db_key_hex_cache
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    if not _DB_SALT.exists():
        raise SecretsError("DB encryption is not enabled (no salt) — call enable_db_encryption first")
    pw = _passphrase()   # raises SecretsError when locked
    kdf = Scrypt(salt=_DB_SALT.read_bytes(), length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    _db_key_hex_cache = kdf.derive(pw.encode("utf-8")).hex()
    return _db_key_hex_cache


def set_db_key() -> None:
    """Prime the DB-key cache at unlock time so the ~tens-of-ms scrypt runs once here, not on the
    first (latency-sensitive) get_conn. No-op when encryption is off or the vault is locked."""
    clear_db_key()
    if db_encryption_enabled() and secret_available():
        db_key_hex()


def clear_db_key() -> None:
    """Drop the cached DB key (on lock or passphrase change). The next get_conn re-derives it."""
    global _db_key_hex_cache
    _db_key_hex_cache = None


# ── Artifact / audit file key (Fernet key derived from the passphrase) ─────────
def file_encryption_enabled() -> bool:
    """True once artifact/audit at-rest encryption is armed (the file salt exists). When False,
    artifacts are written plaintext and read back verbatim, exactly as before encryption."""
    return _FILE_SALT.exists()


def enable_file_encryption() -> None:
    """Create the stable artifact/audit salt (idempotent, 0600). After this, artifacts and audit
    lines are keyed by file_key() and a passphrase is required to read them. Like the DB arm, it
    refuses unless the vault verifier exists, so a stray salt can't arm encryption without an
    established passphrase."""
    if _FILE_SALT.exists():
        return
    if not is_initialized():
        raise SecretsError("cannot enable file encryption before a vault passphrase is established")
    _FILE_SALT.parent.mkdir(parents=True, exist_ok=True)
    _FILE_SALT.write_bytes(os.urandom(_SALT_BYTES))
    try:
        _FILE_SALT.chmod(stat.S_IRUSR | stat.S_IWUSR)   # 0600; best-effort on non-POSIX
    except OSError:
        pass


def disable_file_encryption() -> None:
    """Remove the file-encryption salt (rollback only — for an arm that failed before any artifact
    was actually encrypted). Never call it once artifacts are encrypted: they would be unreadable.
    Drops the cached key too."""
    try:
        _FILE_SALT.unlink()
    except FileNotFoundError:
        pass
    clear_file_key()


def file_key() -> bytes:
    """The urlsafe-b64 Fernet key = scrypt(passphrase, stable file-salt), cached in memory after the
    first derive (scrypt is slow); fail-closed when the vault is locked or encryption isn't armed."""
    global _file_key_cache
    if _file_key_cache:
        return _file_key_cache
    if not _FILE_SALT.exists():
        raise SecretsError("file encryption is not enabled (no salt) — call enable_file_encryption first")
    pw = _passphrase()   # raises SecretsError when locked
    _file_key_cache = _derive_key(pw, _FILE_SALT.read_bytes())
    return _file_key_cache


def set_file_key() -> None:
    """Prime the file-key cache at unlock time so the ~tens-of-ms scrypt runs once here, not on the
    first artifact read/write. No-op when encryption is off or the vault is locked."""
    clear_file_key()
    if file_encryption_enabled() and secret_available():
        file_key()


def clear_file_key() -> None:
    """Drop the cached file key (on lock or passphrase change). Next use re-derives it."""
    global _file_key_cache
    _file_key_cache = None


def encrypt_bytes(raw: bytes) -> bytes:
    """Encrypt raw bytes to a Fernet token under the file key (fail-closed when locked). The token
    carries its own random IV + version + HMAC, so no external salt/envelope is needed."""
    from cryptography.fernet import Fernet

    return Fernet(file_key()).encrypt(raw)


def decrypt_bytes(blob: bytes) -> bytes:
    """Decrypt a Fernet token produced by encrypt_bytes (fail-closed; wrong key / tamper → SecretsError)."""
    from cryptography.fernet import Fernet, InvalidToken

    try:
        return Fernet(file_key()).decrypt(blob)
    except InvalidToken as exc:
        raise SecretsError("could not decrypt artifact — wrong passphrase or tampered?") from exc


def encrypt_line(text: str) -> str:
    """Encrypt one audit line. Returns a urlsafe-b64 ASCII token (newline-free), so one-token-per-line
    framing in the append-only log is preserved."""
    return encrypt_bytes(text.encode("utf-8")).decode("ascii")


def decrypt_line(token: str) -> str:
    """Decrypt one audit line produced by encrypt_line."""
    return decrypt_bytes(token.encode("ascii")).decode("utf-8")


# ── Vault init / unlock (verifier-backed) ─────────────────────────────────────
def is_initialized() -> bool:
    """True once a passphrase has been established (the verifier file exists)."""
    return _VERIFIER.exists()


def initialize_vault(passphrase: str) -> None:
    """Establish a NEW passphrase: write the verifier and set the session passphrase.
    Use on first run when no vault exists yet."""
    passphrase = (passphrase or "").strip()
    if not passphrase:
        raise SecretsError("passphrase must not be empty")
    _VERIFIER.parent.mkdir(parents=True, exist_ok=True)
    _VERIFIER.write_bytes(_encrypt({"marker": _VERIFIER_MARKER}, passphrase))
    try:
        _VERIFIER.chmod(stat.S_IRUSR | stat.S_IWUSR)  # 0600; best-effort on non-POSIX
    except OSError:
        pass
    set_session_passphrase(passphrase)


def unlock(passphrase: str) -> None:
    """Validate `passphrase` against the verifier and set it for this session.
    Raises SecretsError on an empty/incorrect passphrase or an uninitialized vault."""
    passphrase = (passphrase or "").strip()
    if not passphrase:
        raise SecretsError("passphrase must not be empty")
    if not is_initialized():
        raise SecretsError("vault not initialized — create a passphrase first")
    try:
        data = _decrypt(_VERIFIER.read_bytes(), passphrase)
    except SecretsError as exc:
        raise SecretsError("incorrect passphrase") from exc
    if data.get("marker") != _VERIFIER_MARKER:
        raise SecretsError("verifier mismatch")
    set_session_passphrase(passphrase)


# ── Crypto core ───────────────────────────────────────────────────────────────
def _derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a urlsafe-b64 Fernet key from passphrase + salt via scrypt."""
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    kdf = Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    raw = kdf.derive(passphrase.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


def is_encrypted_envelope(raw: str) -> bool:
    """Cheap check: does this file content look like our encrypted envelope
    rather than a legacy plaintext credentials.json?"""
    try:
        obj = json.loads(raw)
    except Exception:
        return False
    return (
        isinstance(obj, dict)
        and obj.get("v") == _ENVELOPE_VERSION
        and "salt" in obj
        and "ct" in obj
    )


def _encrypt(data: dict, passphrase: str) -> bytes:
    from cryptography.fernet import Fernet

    salt = os.urandom(_SALT_BYTES)
    key = _derive_key(passphrase, salt)
    token = Fernet(key).encrypt(json.dumps(data).encode("utf-8"))
    envelope = {
        "v": _ENVELOPE_VERSION,
        "salt": base64.b64encode(salt).decode("ascii"),
        "ct": base64.b64encode(token).decode("ascii"),
    }
    return json.dumps(envelope, indent=2).encode("utf-8")


def _decrypt(blob: bytes, passphrase: str) -> dict:
    from cryptography.fernet import Fernet, InvalidToken

    try:
        envelope = json.loads(blob)
        salt = base64.b64decode(envelope["salt"])
        token = base64.b64decode(envelope["ct"])
    except Exception as exc:  # malformed / not our envelope
        raise SecretsError(f"credentials store is not a valid envelope: {exc}") from exc

    key = _derive_key(passphrase, salt)
    try:
        plain = Fernet(key).decrypt(token)
    except InvalidToken as exc:
        raise SecretsError("could not decrypt — wrong passphrase?") from exc
    return json.loads(plain)


def encrypt(data: dict) -> bytes:
    """Encrypt a dict to envelope bytes under the passphrase in effect (fail-closed)."""
    return _encrypt(data, _passphrase())


def decrypt(blob: bytes) -> dict:
    """Decrypt envelope bytes under the passphrase in effect (fail-closed)."""
    return _decrypt(blob, _passphrase())
