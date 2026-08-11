"""Signer CN policy — the pure gate that stops the sidecar issuing a cert for the
wrong identity. (The step-ca shell-out itself is covered by the docker e2e.)"""

from __future__ import annotations

from signer.policy import (
    cn_authorized,
    csr_authorized,
    expected_cn,
    sans_authorized,
    valid_operator_id,
)


def test_valid_operator_id():
    assert valid_operator_id("alice") is True
    assert valid_operator_id("op-1_2.3") is True
    assert valid_operator_id("") is False
    assert valid_operator_id("has space") is False
    assert valid_operator_id("has:colon") is False     # ':' would break the CN prefix
    assert valid_operator_id("a" * 65) is False         # over length cap


def test_valid_operator_id_rejects_non_str():
    # Boundary: a non-string (e.g. a JSON number) must be rejected, not raise.
    assert valid_operator_id(123) is False
    assert valid_operator_id(None) is False
    assert valid_operator_id(["alice"]) is False


def test_valid_operator_id_is_shared_with_core_certs():
    # The signer re-exports core.certs.valid_operator_id — one source of truth, and
    # anything it accepts must round-trip through operator_id_from_subject.
    from core.certs import operator_id_from_subject
    from core.certs import valid_operator_id as core_valid

    assert valid_operator_id is core_valid
    assert operator_id_from_subject({"CN": expected_cn("alice")}) == "alice"


def test_expected_cn():
    assert expected_cn("alice") == "operator:alice"


def test_cn_authorized_matches_only_exact():
    assert cn_authorized("operator:alice", "alice") is True
    assert cn_authorized(" operator:alice ", "alice") is True   # trimmed
    assert cn_authorized("operator:bob", "alice") is False       # id mismatch
    assert cn_authorized("operator:alice", "bob") is False
    assert cn_authorized("alice", "alice") is False              # missing prefix
    assert cn_authorized("", "alice") is False                   # no CN
    assert cn_authorized("operator:alice", "bad:id") is False    # malformed operator


def test_sans_authorized_allows_empty_and_matching_email_only():
    assert sans_authorized([], "alice") is True                       # CN carries identity
    assert sans_authorized(["EMAIL:alice@team"], "alice") is True      # own email ok
    assert sans_authorized(["email:alice@corp.example"], "alice") is True  # local part matches


def test_sans_authorized_rejects_server_and_wildcard_vectors():
    assert sans_authorized(["DNS:*.internal"], "alice") is False       # wildcard
    assert sans_authorized(["DNS:cp.team"], "alice") is False          # server name
    assert sans_authorized(["IP:10.0.0.1"], "alice") is False
    assert sans_authorized(["URI:spiffe://team/admin"], "alice") is False
    assert sans_authorized(["EMAIL:bob@team"], "alice") is False       # another operator
    assert sans_authorized(["OTHER:whatever"], "alice") is False       # unknown kind -> deny
    # One good + one bad still fails (all-or-nothing).
    assert sans_authorized(["EMAIL:alice@team", "DNS:*.internal"], "alice") is False


def test_csr_authorized_is_cn_and_sans_together():
    assert csr_authorized("operator:alice", [], "alice") is True
    assert csr_authorized("operator:alice", ["EMAIL:alice@team"], "alice") is True
    assert csr_authorized("operator:bob", [], "alice") is False              # bad CN
    assert csr_authorized("operator:alice", ["DNS:*.x"], "alice") is False   # bad SAN
