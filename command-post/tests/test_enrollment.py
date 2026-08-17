"""Enrollment tokens (Phase 1) — the pure token model.

A lead mints a one-time, short-TTL join token for a new operator; the operator
redeems it (with a CSR) at /v1/enroll. This covers only the pure decision layer:
generation, hashing, and the redeem check (match + unused + unexpired). Storage
(the enrollment_tokens table) and step-ca signing live above this, and are tested
separately / by the e2e.
"""

from __future__ import annotations

from core.enrollment import (
    TokenState,
    generate_token,
    hash_token,
    redeemable,
    token_matches,
)


def test_generate_returns_plaintext_and_matching_hash():
    plaintext, token_hash = generate_token()
    assert plaintext and token_hash
    assert token_hash == hash_token(plaintext)
    assert token_hash != plaintext                 # the hash is never the secret
    assert len(token_hash) == 64                   # sha256 hex


def test_generate_is_unique_per_call():
    a, _ = generate_token()
    b, _ = generate_token()
    assert a != b


def test_token_matches_is_constant_time_and_correct():
    plaintext, token_hash = generate_token()
    assert token_matches(plaintext, token_hash) is True
    assert token_matches("wrong", token_hash) is False
    assert token_matches("", token_hash) is False
    assert token_matches(plaintext, "") is False


_NOW = "2026-08-11T12:00:00+00:00"
_LATER = "2026-08-11T18:00:00+00:00"      # within TTL
_PAST = "2026-08-11T06:00:00+00:00"       # already expired


def _state(plaintext: str, *, expires_at: str, used_at: str | None = None) -> TokenState:
    return TokenState(token_hash=hash_token(plaintext), expires_at=expires_at,
                      used_at=used_at)


def test_redeemable_happy_path():
    ok, reason = redeemable(_state("tok", expires_at=_LATER), "tok", _NOW)
    assert ok is True and reason == ""


def test_redeemable_rejects_wrong_token():
    ok, reason = redeemable(_state("tok", expires_at=_LATER), "nope", _NOW)
    assert ok is False and reason == "bad_token"


def test_redeemable_rejects_used_token():
    ok, reason = redeemable(
        _state("tok", expires_at=_LATER, used_at=_NOW), "tok", _NOW)
    assert ok is False and reason == "used"


def test_redeemable_rejects_expired_token():
    ok, reason = redeemable(_state("tok", expires_at=_PAST), "tok", _NOW)
    assert ok is False and reason == "expired"


def test_redeemable_rejects_unparseable_expiry():
    ok, reason = redeemable(_state("tok", expires_at="not-a-date"), "tok", _NOW)
    assert ok is False and reason == "expired"
