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


def test_malformed_subjects_return_none():
    assert operator_id_from_subject({}) is None
    assert operator_id_from_subject({"CN": "alice"}) is None          # no prefix
    assert operator_id_from_subject({"CN": "operator:"}) is None       # empty id
    assert operator_id_from_subject({"SAN": "no-at-sign"}) is None
    assert operator_id_from_subject({"O": "team"}) is None             # wrong field
    assert operator_id_from_subject(None) is None
    assert operator_id_from_subject("operator:alice") is None          # not a dict


def test_whitespace_is_trimmed():
    assert operator_id_from_subject({"CN": "operator: dave "}) == "dave"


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
