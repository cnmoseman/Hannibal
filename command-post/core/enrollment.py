"""Enrollment tokens — the pure decision layer for operator self-enrollment.

Flow (Phase 1): a lead creates a pending operator and mints a ONE-TIME, short-TTL
join token; the operator pastes it into their HC, which generates a keypair + CSR
locally and POSTs {token, csr} to /v1/enroll; the Command Post validates the token
here, has step-ca sign the CSR, records the fingerprint (store.add_operator), and
marks the token used.

This module owns only generation, hashing, and the redeem check. It stores NOTHING
and knows nothing about step-ca or the DB — the enrollment_tokens table and the
signing call live in the app, exactly like core.certs owns trust *logic* while the
store owns trust *state*.

Security properties enforced here:
  * Only the token HASH is ever persisted (generate_token returns the plaintext
    once, for the lead to hand off); a DB leak cannot redeem a token.
  * token_matches is constant-time (hmac.compare_digest) to avoid a timing oracle.
  * redeemable is single-use (used_at) and time-bound (expires_at), default-deny on
    any malformed/again/expired input.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

# 24h default TTL: long enough to hand a token to a teammate, short enough that a
# leaked-but-unused token self-expires. The lead can reissue.
DEFAULT_TTL_SECONDS = 24 * 3600

# 256 bits of entropy; secrets.token_urlsafe(32) -> ~43 url-safe chars.
_TOKEN_BYTES = 32


def hash_token(plaintext: str) -> str:
    """sha256 hex of the token plaintext — the only form ever persisted."""
    return hashlib.sha256((plaintext or "").encode("utf-8")).hexdigest()


def generate_token() -> tuple[str, str]:
    """Return (plaintext, token_hash).

    The plaintext is shown to the lead ONCE and never stored; persist only the
    hash. Callers pair this with an operator id + engagements + expiry in the
    enrollment_tokens row.
    """
    plaintext = secrets.token_urlsafe(_TOKEN_BYTES)
    return plaintext, hash_token(plaintext)


def token_matches(plaintext: str, stored_hash: str) -> bool:
    """Constant-time compare of sha256(plaintext) against a stored hash.

    Default-deny: empty plaintext or empty stored hash is never a match.
    """
    if not plaintext or not stored_hash:
        return False
    return hmac.compare_digest(hash_token(plaintext), stored_hash)


@dataclass(frozen=True)
class TokenState:
    """The persisted facts about a token, as the store hands them back."""

    token_hash: str
    expires_at: str          # ISO-8601
    used_at: str | None      # ISO-8601 when redeemed, else None


def redeemable(state: TokenState, plaintext: str, now_iso: str) -> tuple[bool, str]:
    """Decide whether a presented token may be redeemed right now.

    Returns (ok, reason); reason is '' on success, else a machine code:
    'bad_token' (no/So mismatched hash), 'used' (already redeemed), or 'expired'
    (past expiry, or an unparseable/absent expiry — treated as expired, never
    fail-open).
    """
    if not token_matches(plaintext, state.token_hash):
        return False, "bad_token"
    if state.used_at:
        return False, "used"
    from core.fingerprint import parse_instant

    exp = parse_instant(state.expires_at)
    now = parse_instant(now_iso)
    if exp is None or now is None or now > exp:
        return False, "expired"
    return True, ""
