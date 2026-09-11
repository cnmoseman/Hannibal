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
import secrets as _pysecrets   # stdlib CSPRNG (token_bytes/token_urlsafe); our module shadows the name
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

# ── DEK/KEK indirection (recovery-code + change-passphrase support) ────────────
# A vault created after this feature stores a stable random INTERNAL secret ("IP") in
# data/.vault_keys, wrapped independently under BOTH the user passphrase and a recovery code. IP —
# not the user passphrase — is what set_session_passphrase() holds and what every downstream
# derivation (db_key_hex/file_key/credentials/verifier) uses, so the store is unlocked by EITHER the
# passphrase or the recovery code with ZERO re-encryption, and a passphrase change is O(1).
#
# _DATA_DIR / _KEYS are module attrs (same indirection as _DB_SALT/_FILE_SALT) so tests/conftest can
# redirect them to a throwaway dir for salt isolation. A vault WITHOUT .vault_keys is LEGACY (the
# user passphrase IS the secret, exactly as before); recovery/change-passphrase are unavailable for
# it and its unlock path is untouched.
_DATA_DIR = Path("./data")
_KEYS = _DATA_DIR / ".vault_keys"
_KEYS_VERSION = 1

# Server-side minimum passphrase length, enforced in initialize_vault + change_passphrase.
_MIN_PASSPHRASE_LEN = 8

# Recovery code: 160 bits (secrets.token_bytes(20)) encoded MSB-first, 5 bits/char, over Crockford
# base32 (excludes I, L, O, U) -> exactly 32 canonical chars. The DISPLAY form is "HANN-" + eight
# 4-char groups joined by dashes; only the 32-char canonical (no prefix/dashes) is fed to scrypt.
_CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_RECOVERY_RAW_BYTES = 20      # 160 bits -> 32 base32 chars (160 / 5)
_RECOVERY_CHARS = 32
_RECOVERY_PREFIX = "HANN-"    # exact display prefix (WITH the dash), stripped before decoding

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


# ── Atomic on-disk writes ─────────────────────────────────────────────────────
def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write `data` to `path` atomically and 0600: a temp file in the SAME dir, flushed + fsynced,
    then os.replace (atomic on one filesystem). A torn write to the verifier or the key-wrap file
    would BRICK the vault (an unreadable IP means no passphrase or recovery code can ever open the
    store), so both go through here. chmod is best-effort on non-POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(path))
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)   # 0600; best-effort on non-POSIX
    except OSError:
        pass


# ── Recovery code (Crockford base32 over 160 bits) ────────────────────────────
def generate_recovery_code() -> str:
    """Generate a fresh recovery code and return its DISPLAY form: "HANN-" followed by eight 4-char
    groups joined by dashes. 160 bits of entropy (secrets.token_bytes(20)) are encoded MSB-first,
    5 bits per character, over the Crockford base32 alphabet (excludes I, L, O, U) -> exactly 32
    canonical characters. The canonical 32-char form (no prefix/dashes, via normalize_recovery_code)
    is what is fed to scrypt."""
    raw = _pysecrets.token_bytes(_RECOVERY_RAW_BYTES)          # 20 bytes = 160 bits
    bits = int.from_bytes(raw, "big")
    chars = [
        _CROCKFORD_ALPHABET[(bits >> (5 * (_RECOVERY_CHARS - 1 - i))) & 0x1F]
        for i in range(_RECOVERY_CHARS)
    ]
    canonical = "".join(chars)
    groups = [canonical[i:i + 4] for i in range(0, _RECOVERY_CHARS, 4)]
    return _RECOVERY_PREFIX + "-".join(groups)


def normalize_recovery_code(raw: str) -> str:
    """Canonicalize a typed recovery code to the exact 32-char Crockford form fed to scrypt.

    Store-time and verify-time MUST both call this identical function so the bytes match. Steps:
      1. uppercase, then strip ALL whitespace;
      2. strip an exact leading "HANN-" prefix (with the dash) FIRST, then remove the remaining
         group dashes — so the bare letters "HANN" inside the body are never blind-stripped;
      3. Crockford-map the ambiguous glyphs O->0, I->1, L->1 (a typed U is NOT remapped, so it
         fails the charset check below rather than silently mapping to something valid);
      4. require every character in the Crockford alphabet AND a length of exactly 32.
    A wrong-but-valid code raises the SAME SecretsError text as a malformed one (no closeness leak).
    """
    s = (raw or "").upper()
    s = "".join(s.split())                      # strip all whitespace (spaces/tabs/newlines)
    if s.startswith(_RECOVERY_PREFIX):          # exact "HANN-" (prefix only), never the bare letters
        s = s[len(_RECOVERY_PREFIX):]
    s = s.replace("-", "")                       # remaining group dashes
    s = s.replace("O", "0").replace("I", "1").replace("L", "1")   # Crockford ambiguity map
    if len(s) != _RECOVERY_CHARS or any(c not in _CROCKFORD_ALPHABET for c in s):
        raise SecretsError("invalid recovery code")
    return s


# ── DEK/KEK key-wrap store (data/.vault_keys) ─────────────────────────────────
def _is_dek_scheme() -> bool:
    """True when this vault uses the DEK/KEK indirection — i.e. the key-wrap file exists. A vault
    WITHOUT it is LEGACY (the user passphrase is itself the secret, exactly as before this feature)."""
    return _KEYS.exists()


def _read_keys() -> dict:
    try:
        return json.loads(_KEYS.read_bytes())
    except Exception as exc:
        raise SecretsError("vault key store is unreadable") from exc


def _write_keys(obj: dict) -> None:
    _atomic_write_bytes(_KEYS, json.dumps(obj, indent=2).encode("utf-8"))


def _wrap(internal: str, secret_str: str) -> dict:
    """Wrap the internal secret under `secret_str`, returning the {v,salt,ct} envelope as a dict
    (each call salts independently, so the same IP wrapped twice yields different envelopes)."""
    return json.loads(_encrypt({"s": internal}, secret_str))


def _unwrap(envelope: dict, secret_str: str) -> str:
    """Recover the internal secret from an envelope wrapped under `secret_str`. SecretsError on a
    wrong secret (InvalidToken) or a malformed envelope."""
    data = _decrypt(json.dumps(envelope).encode("utf-8"), secret_str)
    internal = data.get("s") or ""
    if not internal:
        raise SecretsError("vault key store envelope is malformed")
    return internal


# ── Vault init / unlock / recover / change-passphrase (verifier-backed) ───────
def is_initialized() -> bool:
    """True once a passphrase has been established (the verifier file exists)."""
    return _VERIFIER.exists()


def initialize_vault(passphrase: str, enforce_min_len: bool = True) -> str:
    """Establish a NEW vault (DEK/KEK scheme) and RETURN its display recovery code.

    Generates a stable random internal secret (IP), writes data/.vault_keys with IP wrapped
    independently under both the user passphrase and a fresh recovery code, writes the verifier keyed
    by IP, and sets the session passphrase to IP. The key-wrap is written BEFORE the verifier so a
    crash between the two atomic writes leaves is_initialized() False and the next first-run CREATE
    regenerates cleanly (the reverse order could strand a verifier keyed by a now-lost IP). The
    recovery code is returned to the caller ONCE — it is never logged or persisted in plaintext."""
    passphrase = (passphrase or "").strip()
    if not passphrase:
        raise SecretsError("passphrase must not be empty")
    # The >=8 floor is the INTERACTIVE-create minimum. Headless bootstrap (establish_headless_vault)
    # passes enforce_min_len=False so an operator's pre-existing short HANNIBAL_SECRET still creates
    # the vault on a fresh deploy (no silent boot-locked regression); it logs a warning instead.
    if enforce_min_len and len(passphrase) < _MIN_PASSPHRASE_LEN:
        raise SecretsError(f"passphrase must be at least {_MIN_PASSPHRASE_LEN} characters")
    internal = _pysecrets.token_urlsafe(32)                 # the stable internal secret (IP)
    display_code = generate_recovery_code()
    keys = {
        "v": _KEYS_VERSION,
        "pass": _wrap(internal, passphrase),
        "recovery": _wrap(internal, normalize_recovery_code(display_code)),
    }
    _write_keys(keys)                                        # atomic 0600 — key-wrap first
    _atomic_write_bytes(_VERIFIER, _encrypt({"marker": _VERIFIER_MARKER}, internal))   # verifier last
    set_session_passphrase(internal)
    return display_code


def unlock(passphrase: str) -> None:
    """Validate `passphrase` and set the session secret. In the DEK scheme the passphrase unwraps the
    internal secret (IP) and IP becomes the session passphrase; in the LEGACY scheme the passphrase
    is validated against the verifier and used directly (behavior unchanged). Raises SecretsError on
    an empty/incorrect passphrase or an uninitialized vault."""
    passphrase = (passphrase or "").strip()
    if not passphrase:
        raise SecretsError("passphrase must not be empty")
    if not is_initialized():
        raise SecretsError("vault not initialized — create a passphrase first")
    if _is_dek_scheme():
        keys = _read_keys()
        try:
            internal = _unwrap(keys["pass"], passphrase)
        except (SecretsError, KeyError, TypeError) as exc:
            raise SecretsError("incorrect passphrase") from exc
        set_session_passphrase(internal)
        return
    # LEGACY: no key-wrap — the user passphrase IS the secret, exactly as before this feature.
    try:
        data = _decrypt(_VERIFIER.read_bytes(), passphrase)
    except SecretsError as exc:
        raise SecretsError("incorrect passphrase") from exc
    if data.get("marker") != _VERIFIER_MARKER:
        raise SecretsError("verifier mismatch")
    set_session_passphrase(passphrase)


def recovery_available() -> bool:
    """True when the vault is DEK-scheme AND its key-wrap holds a non-empty recovery envelope, i.e.
    the operator can unlock with a recovery code. Always False for a legacy vault."""
    if not _is_dek_scheme():
        return False
    try:
        keys = _read_keys()
    except SecretsError:
        return False
    return bool(keys.get("recovery"))


def recover(code: str) -> None:
    """Unlock via a recovery code. Does NOT rotate the code.

    Normalizes and unwraps the internal secret from the recovery envelope and sets it as the session
    secret. Rotation is deferred to a successful change_passphrase — so if the operator abandons the
    forced set-new-passphrase step (e.g. reloads mid-flow), the recovery code is STILL valid and they
    are not locked out (rotating here would mint a replacement the UI might never display). A
    normalization/decrypt failure raises SecretsError("invalid recovery code") — the same text for a
    malformed and a wrong-but-valid code, so nothing leaks whether the code was close. DEK-scheme
    vaults only."""
    if not _is_dek_scheme():
        raise SecretsError("recovery is not available for this vault")
    keys = _read_keys()
    rec = keys.get("recovery")
    if not rec:
        raise SecretsError("recovery is not available for this vault")
    canonical = normalize_recovery_code(code)               # raises "invalid recovery code" on shape
    try:
        internal = _unwrap(rec, canonical)
    except SecretsError as exc:
        raise SecretsError("invalid recovery code") from exc
    set_session_passphrase(internal)


def change_passphrase(new_passphrase: str) -> str:
    """Change the operator passphrase in O(1) and rotate the recovery code; return the new display
    code. Requires the vault UNLOCKED (the internal secret must be in the session). Rewrites ONLY the
    "pass" and "recovery" wraps under the new secrets — the internal secret and the verifier are
    unchanged, so NO data is re-encrypted. DEK-scheme vaults only."""
    if not _is_dek_scheme():
        raise SecretsError("change-passphrase is not available for this vault")
    if not secret_available():
        raise SecretsError("vault is locked — unlock before changing the passphrase")
    new_passphrase = (new_passphrase or "").strip()
    if len(new_passphrase) < _MIN_PASSPHRASE_LEN:
        raise SecretsError(f"passphrase must be at least {_MIN_PASSPHRASE_LEN} characters")
    internal = _current_passphrase()                        # in DEK mode the session secret IS IP
    if not internal:
        raise SecretsError("vault is locked — unlock before changing the passphrase")
    # Defensive: confirm the session secret really is the internal secret (guards the rare case of a
    # stray HANNIBAL_SECRET env fallback that never went through unlock) before we re-wrap under it —
    # wrapping the wrong value would strand the verifier keyed by the real IP.
    try:
        marker = _decrypt(_VERIFIER.read_bytes(), internal)
        if marker.get("marker") != _VERIFIER_MARKER:
            raise SecretsError("session secret does not match the vault")
    except SecretsError as exc:
        raise SecretsError("vault is locked — unlock before changing the passphrase") from exc
    keys = _read_keys()
    keys["pass"] = _wrap(internal, new_passphrase)
    new_display = generate_recovery_code()
    keys["recovery"] = _wrap(internal, normalize_recovery_code(new_display))
    _write_keys(keys)                                       # atomic; verifier + IP untouched
    return new_display


def regenerate_recovery_code() -> str:
    """Mint a FRESH recovery code (invalidating the old one) and return its display form. Requires the
    vault UNLOCKED. Rewrites ONLY the "recovery" wrap under the new code; the passphrase wrap, the
    internal secret, and the verifier are untouched, so NO data is re-encrypted. This is the escape
    hatch when the one-time code was never saved (a first-run create interrupted before the operator
    stored it, or a reload on the reveal panel) — the operator regenerates one while still unlocked.
    DEK-scheme vaults only."""
    if not _is_dek_scheme():
        raise SecretsError("recovery codes are not available for this vault")
    if not secret_available():
        raise SecretsError("vault is locked — unlock before regenerating a recovery code")
    internal = _current_passphrase()                        # in DEK mode the session secret IS IP
    if not internal:
        raise SecretsError("vault is locked — unlock before regenerating a recovery code")
    # Defensive: confirm the session secret really is the internal secret before re-wrapping under it
    # (guards a stray HANNIBAL_SECRET env fallback that never went through unlock).
    try:
        marker = _decrypt(_VERIFIER.read_bytes(), internal)
        if marker.get("marker") != _VERIFIER_MARKER:
            raise SecretsError("session secret does not match the vault")
    except SecretsError as exc:
        raise SecretsError("vault is locked — unlock before regenerating a recovery code") from exc
    keys = _read_keys()
    new_display = generate_recovery_code()
    keys["recovery"] = _wrap(internal, normalize_recovery_code(new_display))
    _write_keys(keys)                                       # atomic; "pass" + verifier + IP untouched
    return new_display


def rollback_vault_creation() -> None:
    """Undo a just-created vault whose post-create wiring (arm/bootstrap) failed. Removes the key-wrap
    and verifier so is_initialized() is False again and the next first-run CREATE mints a FRESH
    recovery code — otherwise the vault stays initialized and a retry takes the unlock branch, which
    never re-shows the one-time code, stranding a code the operator never saw. Best-effort; also drops
    any armed salts + the session so nothing half-armed lingers. DEK/legacy safe."""
    for p in (_KEYS, _VERIFIER, _DB_SALT, _FILE_SALT):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass   # best-effort; a leftover salt without a verifier is caught by the unlock orphan-guard
    clear_session_passphrase()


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
