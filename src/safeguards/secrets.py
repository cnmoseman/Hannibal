"""Encryption-at-rest for stored API credentials.

Credentials saved through the OSINT page used to land in `data/credentials.json`
as plaintext. This module encrypts that blob with Fernet (AES-128-CBC + HMAC)
using a key derived from a master passphrase in the `HANNIBAL_SECRET` env var.

Design:
  • Key = scrypt(passphrase, per-file random salt). A fresh salt is generated on
    every write, so re-saving never reuses a key stream.
  • On-disk format is a small JSON envelope: {"v":1,"salt":<b64>,"ct":<b64>}.
    The salt travels with the ciphertext so decrypt can re-derive the key.
  • No passphrase → storage is disabled (SecretsError), never a silent plaintext
    fallback. Reads still fall back to env vars upstream.

`load_dotenv()` is invoked on import so `HANNIBAL_SECRET` (and the existing OSINT
`*_API_KEY` env fallbacks) are populated from `.env` — the app never called it
before, so `.env` was effectively dead.
"""
from __future__ import annotations

import base64
import json
import os

from dotenv import load_dotenv

load_dotenv()

_SECRET_ENV = "HANNIBAL_SECRET"
_ENVELOPE_VERSION = 1
_SALT_BYTES = 16
# scrypt work factors (RFC 7914 interactive-login range; ~tens of ms to derive).
_SCRYPT_N = 2 ** 15
_SCRYPT_R = 8
_SCRYPT_P = 1


class SecretsError(RuntimeError):
    """Raised when encryption/decryption can't proceed (missing/incorrect secret)."""


def secret_available() -> bool:
    """True when a non-empty HANNIBAL_SECRET is set in the environment."""
    return bool((os.environ.get(_SECRET_ENV) or "").strip())


def _passphrase() -> str:
    pw = (os.environ.get(_SECRET_ENV) or "").strip()
    if not pw:
        raise SecretsError(
            f"{_SECRET_ENV} is not set — cannot encrypt/decrypt credentials. "
            "Set it in .env or the environment, then retry."
        )
    return pw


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


def encrypt(data: dict) -> bytes:
    """Encrypt a credentials dict to envelope bytes ready to write to disk."""
    from cryptography.fernet import Fernet

    salt = os.urandom(_SALT_BYTES)
    key = _derive_key(_passphrase(), salt)
    token = Fernet(key).encrypt(json.dumps(data).encode("utf-8"))
    envelope = {
        "v": _ENVELOPE_VERSION,
        "salt": base64.b64encode(salt).decode("ascii"),
        "ct": base64.b64encode(token).decode("ascii"),
    }
    return json.dumps(envelope, indent=2).encode("utf-8")


def decrypt(blob: bytes) -> dict:
    """Decrypt envelope bytes back into a credentials dict.

    Raises SecretsError on a missing passphrase, malformed envelope, or a
    wrong passphrase (Fernet auth failure)."""
    from cryptography.fernet import Fernet, InvalidToken

    try:
        envelope = json.loads(blob)
        salt = base64.b64decode(envelope["salt"])
        token = base64.b64decode(envelope["ct"])
    except Exception as exc:  # malformed / not our envelope
        raise SecretsError(f"credentials store is not a valid envelope: {exc}") from exc

    key = _derive_key(_passphrase(), salt)
    try:
        plain = Fernet(key).decrypt(token)
    except InvalidToken as exc:
        raise SecretsError(
            f"could not decrypt credentials — wrong {_SECRET_ENV}?"
        ) from exc
    return json.loads(plain)
