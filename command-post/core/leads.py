"""Named lead accounts — password hashing & verification.

Leads manage the Command Post (create operators, issue enrollment tokens, assign
work). They are NAMED accounts rather than one shared admin, so the audit chain's
created_by / assigned_by identifies who acted. This module is the pure crypto
layer: stdlib PBKDF2-HMAC-SHA256 (no external dependency), constant-time verify,
salt-per-hash, and a self-describing encoding so the work factor can rise later
without invalidating old hashes. The lead_accounts table and the require_lead
HTTP-Basic gate live in the app.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

_ALGO = "pbkdf2_sha256"
_ITERATIONS = 600_000           # OWASP-ish 2024 floor for PBKDF2-SHA256
_SALT_BYTES = 16


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


def hash_password(password: str, *, iterations: int = _ITERATIONS) -> str:
    """Return a self-describing hash ``pbkdf2_sha256$<iters>$<salt_b64>$<hash_b64>``.

    A fresh random salt per call means two hashes of the same password differ. The
    plaintext is never stored. Raises ValueError on an empty password.
    """
    if not password:
        raise ValueError("password must be non-empty")
    salt = secrets.token_bytes(_SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{_ALGO}${iterations}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time check of a password against a stored encoding.

    Default-deny: an empty password or a missing/malformed/unknown-algorithm
    encoding returns False rather than raising.
    """
    if not password or not stored:
        return False
    try:
        algo, iter_s, salt_b64, hash_b64 = stored.split("$")
        if algo != _ALGO:
            return False
        iterations = int(iter_s)
        salt = _unb64(salt_b64)
        expected = _unb64(hash_b64)
    except Exception:
        return False
    if iterations <= 0 or not salt or not expected:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(dk, expected)
