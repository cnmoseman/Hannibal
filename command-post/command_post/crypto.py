"""Optional at-rest blob encryption for the two sensitive Command Post columns.

Opt-in (COMMAND_POST_BLOB_ENCRYPTION=on + a 32-byte Docker-secret DEK). Encrypts NEW writes only;
reads auto-detect the envelope, so legacy plaintext rows and newly-encrypted rows both read back with
NO migration. When the key is None (default off, or no DEK) every function is a pass-through and the
`cryptography` package is never imported — so the pure-core suite runs with no new hard dependency.

On-disk formats (AES-256-GCM, a fresh 12-byte nonce per write, key = the 32-byte DEK):
  - findings_agg.data (jsonb, STAYS jsonb): {"__enc__": "<b64(nonce|ciphertext|tag)>", "v": 1}
  - operator_audit.output (text):          "hbenc1:<b64(nonce|ciphertext|tag)>"

Reads FAIL CLOSED: if a value is an encrypted envelope but no key is available, unwrap raises
BlobDecryptError rather than returning ciphertext as if it were plaintext (which would corrupt the
audit hash-chain verification and leak garbage to the dashboard).
"""
from __future__ import annotations

from typing import Any, Optional

_ENC_KEY = "__enc__"           # marker key in the jsonb envelope
_ENC_VERSION = 1
_TEXT_PREFIX = "hbenc1:"       # marker prefix on encrypted text
_NONCE_BYTES = 12


class BlobDecryptError(RuntimeError):
    """A value is encrypted but no DEK is available to decrypt it (fail-closed read)."""


def _seal(plaintext: bytes, key: bytes) -> str:
    import base64
    import os

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(_NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)   # ct includes the GCM tag
    return base64.b64encode(nonce + ct).decode("ascii")


def _open(blob_b64: str, key: bytes) -> bytes:
    import base64

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    raw = base64.b64decode(blob_b64)
    nonce, ct = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, ct, None)


def _is_json_envelope(data: Any) -> bool:
    """A value is OUR envelope only if it is EXACTLY {"__enc__": <str>, "v": 1} — no more, no less.
    findings_agg.data is operator/scanner-controlled JSON, so a lax "has an __enc__ key" check would
    (a) let a value that merely contains __enc__ skip encryption, and (b) try to decrypt arbitrary
    content on read. Strict shape-matching means real finding data is never mistaken for ciphertext."""
    return (isinstance(data, dict) and len(data) == 2
            and isinstance(data.get(_ENC_KEY), str) and data.get("v") == _ENC_VERSION)


# ── findings_agg.data (jsonb) ─────────────────────────────────────────────────────────────────
def wrap_json(data: Any, key: Optional[bytes]) -> Any:
    """Encrypt a jsonb-bound value into {"__enc__":..,"v":1}. Pass-through only when key is None or
    the value is None. ALWAYS encrypts otherwise — never skips on content (the write path only ever
    receives plaintext, since reads decrypt before the in-Python merge), so a value that happens to
    look like an envelope is sealed wholesale rather than silently stored in the clear."""
    if key is None or data is None:
        return data
    import json

    payload = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return {_ENC_KEY: _seal(payload, key), "v": _ENC_VERSION}


def unwrap_json(data: Any, key: Optional[bytes]) -> Any:
    """Decrypt an envelope back to the original value. A value that is NOT a strict envelope (legacy
    plaintext, or arbitrary finding data) passes through unchanged. A real envelope with no key, a
    wrong key, or corrupt ciphertext FAILS CLOSED (BlobDecryptError) — callers isolate per-row so one
    bad row degrades rather than failing the whole listing."""
    if not _is_json_envelope(data):
        return data
    if key is None:
        raise BlobDecryptError("findings data is encrypted but no DEK is available")
    import json

    try:
        return json.loads(_open(data[_ENC_KEY], key).decode("utf-8"))
    except BlobDecryptError:
        raise
    except Exception as exc:   # bad base64 / GCM InvalidTag / bad nonce -> typed, not a raw 500
        raise BlobDecryptError("findings data could not be decrypted (wrong key or corrupt)") from exc


# ── operator_audit.output (text) ──────────────────────────────────────────────────────────────
def wrap_text(text: Any, key: Optional[bytes]) -> Any:
    """Encrypt text into "hbenc1:<b64>". Pass-through only when key is None or the value is
    empty/blank. ALWAYS encrypts otherwise — never skips on the prefix, so output that legitimately
    begins with "hbenc1:" is sealed (and round-trips), not silently stored in the clear."""
    if key is None or not text:
        return text
    return _TEXT_PREFIX + _seal(str(text).encode("utf-8"), key)


def unwrap_text(text: Any, key: Optional[bytes]) -> Any:
    """Decrypt "hbenc1:<b64>" back to text. Text without the prefix (legacy plaintext) passes through
    unchanged. A prefixed value with no key, a wrong key, or corrupt ciphertext FAILS CLOSED
    (BlobDecryptError) — callers isolate per-row."""
    if not isinstance(text, str) or not text.startswith(_TEXT_PREFIX):
        return text
    if key is None:
        raise BlobDecryptError("audit output is encrypted but no DEK is available")
    try:
        return _open(text[len(_TEXT_PREFIX):], key).decode("utf-8")
    except BlobDecryptError:
        raise
    except Exception as exc:
        raise BlobDecryptError("audit output could not be decrypted (wrong key or corrupt)") from exc
