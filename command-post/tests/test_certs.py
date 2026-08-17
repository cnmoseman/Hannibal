"""App-layer identity & authz: subject parsing, trust gate, engagement RBAC."""

from core.certs import operator_id_from_subject, is_trusted, authorize


# --- operator_id_from_subject --------------------------------------------

def test_cn_operator_prefix():
    assert operator_id_from_subject({"CN": "operator:alice"}) == "alice"
    assert operator_id_from_subject({"commonName": "operator:bob"}) == "bob"


def test_san_email_style():
    assert operator_id_from_subject({"SAN": "alice@team"}) == "alice"
    assert operator_id_from_subject({"subjectAltName": "carol@team"}) == "carol"


def test_cn_takes_precedence_over_san():
    subj = {"CN": "operator:alice", "SAN": "bob@team"}
    assert operator_id_from_subject(subj) == "alice"


def test_malformed_subjects_return_empty():
    # "" is the single not-an-operator sentinel (callers 403 on `not operator_id`);
    # no path returns None, so the read side has one falsy value to check.
    assert operator_id_from_subject({}) == ""
    assert operator_id_from_subject({"CN": "alice"}) == ""          # no prefix
    assert operator_id_from_subject({"CN": "operator:"}) == ""      # empty id
    assert operator_id_from_subject({"SAN": "no-at-sign"}) == ""
    assert operator_id_from_subject({"O": "team"}) == ""            # wrong field
    assert operator_id_from_subject(None) == ""
    assert operator_id_from_subject("operator:alice") == ""         # not a dict


def test_whitespace_is_trimmed():
    assert operator_id_from_subject({"CN": "operator: dave "}) == "dave"


def test_valid_cn_round_trips_unchanged():
    # The single-source-of-truth read must not perturb a well-formed id: every
    # char class the shared valid_operator_id allows survives the round trip.
    assert operator_id_from_subject({"CN": "operator:alice-01_x.y"}) == "alice-01_x.y"
    assert operator_id_from_subject({"SAN": "bob_2@team"}) == "bob_2"


def test_derived_id_that_fails_validation_is_rejected():
    # A subject the signer never would have minted must NOT yield an unvalidated
    # id onto the read path (RBAC / audit / assignment scoping). Each of these
    # parses to a non-empty local-part that violates the safe charset / length,
    # so validation collapses it to the "" sentinel rather than passing it through.
    assert operator_id_from_subject({"CN": "operator:a b"}) == ""        # internal space
    assert operator_id_from_subject({"CN": "operator:../.."}) == ""      # path traversal
    assert operator_id_from_subject({"CN": "operator:foo:bar"}) == ""    # embedded colon
    assert operator_id_from_subject({"CN": "operator:" + "a" * 65}) == ""  # over length (>64)
    assert operator_id_from_subject({"SAN": "a b@team"}) == ""           # junk SAN local-part
    assert operator_id_from_subject({"SAN": "../x@team"}) == ""


def test_malformed_cn_does_not_fall_through_to_valid_san():
    # Default-deny: a present-but-invalid CN is rejected outright; a legitimate
    # SAN alongside it must not rescue the identity (that would be a downgrade
    # from CN-precedence into attacker-chosen SAN).
    assert operator_id_from_subject({"CN": "operator:a b", "SAN": "alice@team"}) == ""


# --- is_trusted (the P0 unknown-cert-rejected gate) ----------------------

def test_known_fingerprint_is_trusted():
    trusted = {"aa:bb", "cc:dd"}
    assert is_trusted("aa:bb", trusted) is True


def test_unknown_fingerprint_is_rejected():
    trusted = {"aa:bb"}
    assert is_trusted(" zz:99", trusted) is False
    assert is_trusted("zz:99", trusted) is False


def test_empty_or_missing_fingerprint_is_rejected():
    assert is_trusted("", {"aa:bb"}) is False
    assert is_trusted(None, {"aa:bb"}) is False


def test_empty_trust_store_rejects_everything():
    assert is_trusted("aa:bb", set()) is False


# --- authorize (engagement-scoped RBAC) ----------------------------------

def test_enrolled_operator_may_push():
    rbac = {"alice": {"eng1", "eng2"}, "bob": {"eng2"}}
    assert authorize("alice", "eng1", rbac) is True
    assert authorize("bob", "eng2", rbac) is True


def test_operator_cannot_push_to_unenrolled_engagement():
    rbac = {"alice": {"eng1"}, "bob": {"eng2"}}
    assert authorize("alice", "eng2", rbac) is False   # alice not on eng2
    assert authorize("bob", "eng1", rbac) is False


def test_unknown_operator_is_denied():
    assert authorize("mallory", "eng1", {"alice": {"eng1"}}) is False


def test_empty_ids_are_denied():
    rbac = {"alice": {"eng1"}}
    assert authorize("", "eng1", rbac) is False
    assert authorize("alice", "", rbac) is False
