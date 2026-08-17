"""Named lead accounts — password hashing/verification (the pure crypto layer).

Leads are the humans who manage the Command Post (create operators, issue tokens,
assign work). Named accounts, not one shared admin, so the audit's created_by /
assigned_by is meaningful. Storage (lead_accounts table) + the HTTP-Basic gate
live in the app; this covers only hash/verify.
"""

from __future__ import annotations

from core.leads import hash_password, verify_password


# Low iteration count keeps the suite fast; verify reads the count from the hash.
_FAST = 1000


def test_hash_verify_roundtrip():
    h = hash_password("s3cret-lead-pw", iterations=_FAST)
    assert verify_password("s3cret-lead-pw", h) is True
    assert verify_password("wrong", h) is False


def test_hash_is_salted_and_not_reversible():
    a = hash_password("same", iterations=_FAST)
    b = hash_password("same", iterations=_FAST)
    assert a != b                      # random salt -> different encodings
    assert "same" not in a             # plaintext never appears
    assert a.startswith("pbkdf2_sha256$")


def test_verify_rejects_empty_and_malformed():
    h = hash_password("pw", iterations=_FAST)
    assert verify_password("", h) is False
    assert verify_password("pw", "") is False
    assert verify_password("pw", "not-a-hash") is False
    assert verify_password("pw", "pbkdf2_sha256$bad$x$y") is False


def test_hash_rejects_empty_password():
    import pytest

    with pytest.raises(ValueError):
        hash_password("", iterations=_FAST)


def test_verify_is_iteration_agnostic():
    # A hash made with a different iteration count still verifies (count is stored).
    h = hash_password("pw", iterations=2048)
    assert verify_password("pw", h) is True
