"""Tests for the CrossLinked-style employee enumeration (Bing parse + email permute),
plus the discover-derived name normalizer and ARIN POC parsing helpers."""
from src.osint.people import (
    _parse_bing_linkedin, _infer_email_format, _split_name, hunter_people,
    _normalize_name, _sec_reorder, _poc_to_person, _poc_handles,
)


# ── name normalization (#3) ──────────────────────────────────────────────────

def test_normalize_name_casing():
    assert _normalize_name("TIMOTHY COOK") == "Timothy Cook"
    assert _normalize_name("  jane   DOE ") == "Jane Doe"
    assert _normalize_name("mcdonald") == "McDonald"
    assert _normalize_name("o'brien") == "O'Brien"
    assert _normalize_name("SMITH-JONES") == "Smith-Jones"   # both hyphen segments capped
    assert _normalize_name("") == ""


def test_normalize_name_keeps_suffixes():
    assert _normalize_name("JOHN SMITH III") == "John Smith III"
    assert _normalize_name("john smith jr") == "John Smith Jr"


def test_sec_reorder_surname_first():
    # SEC <rptOwnerName> is surname-first, no comma.
    assert _sec_reorder("Cook Timothy D") == "Timothy D Cook"
    assert _sec_reorder("Musk Elon") == "Elon Musk"
    # trailing generational suffix stays last (space + comma forms)
    assert _sec_reorder("Smith John Jr") == "John Smith Jr"
    assert _sec_reorder("Cook, Timothy D Jr") == "Timothy D Cook Jr"
    # a bare single-letter "V" is a middle initial, NOT a generational suffix
    assert _sec_reorder("Smith John V") == "John V Smith"
    # comma form "Last, First"
    assert _sec_reorder("Cook, Timothy") == "Timothy Cook"
    # single token / empty are passed through
    assert _sec_reorder("Prince") == "Prince"
    assert _sec_reorder("") == ""


def test_sec_name_pipeline_reorders_and_cases():
    # the two compose the way _sec_form4_people applies them
    assert _normalize_name(_sec_reorder("COOK TIMOTHY D")) == "Timothy D Cook"


# ── ARIN POC parsing (#4) ────────────────────────────────────────────────────

def test_poc_handles_extracts_pairs():
    blob = {"pocLinkRef": [
        {"@handle": "ABC-ARIN", "@function": "AD"},
        {"@handle": "XYZ-ARIN", "@function": "T"},
        {"@description": "no handle here"},
    ]}
    assert _poc_handles(blob) == [("ABC-ARIN", "AD"), ("XYZ-ARIN", "T")]
    assert _poc_handles({}) == [] and _poc_handles(None) == []


def test_poc_to_person_named_contact():
    poc = {
        "firstName": {"$": "JANE"}, "lastName": {"$": "doe"},
        "companyName": {"$": "Acme"},
        "phones": {"phone": [{"number": {"$": "+1-555-0100"}}]},
        "emails": {"email": [{"$": "jane@acme.example.com"}]},
    }
    person = _poc_to_person(poc, "AD")
    assert person["name"] == "Jane Doe"          # casing normalized
    assert person["title"] == "Admin"            # function code mapped
    assert person["phones"] == ["+1-555-0100"]
    assert person["emails"] == ["jane@acme.example.com"]


def test_poc_to_person_drops_role_mailbox():
    # A role contact with no human name (abuse@/noc@) is dropped.
    poc = {"emails": {"email": [{"$": "abuse@acme.example.com"}]}}
    assert _poc_to_person(poc, "AB") is None


def test_parse_bing_only_real_linkedin_profiles():
    html = (
        '<h2><a href="x">John Smith - Senior Security Engineer - Acme Federal | LinkedIn</a></h2>'
        '<h2><a>Jane A. Doe - Director of IT at Acme | LinkedIn</a></h2>'
        '<h2><a>Some Product - Buy Now</a></h2>'          # not a profile → dropped
        '<h2><a>Acme Federal: Home</a></h2>'                # company page → dropped
    )
    names = [n for n, _ in _parse_bing_linkedin(html)]
    assert "John Smith" in names and "Jane A. Doe" in names
    assert "Some Product" not in names and "Acme Federal" not in names


def test_email_format_inferred_from_harvested():
    fn, label = _infer_email_format(["jsmith@acme.example.com"], [{"name": "John Smith"}], "acme.example.com")
    assert fn(*_split_name("John Smith")) == "jsmith"
    assert "inferred" in label


def test_email_format_default_guess():
    fn, label = _infer_email_format([], [{"name": "Jane Doe"}], "acme.example.com")
    assert fn(*_split_name("Jane Doe")) == "jane.doe"
    assert "guess" in label


async def test_hunter_people_no_key_is_noop(monkeypatch):
    monkeypatch.setattr("src.osint.breach._load_creds", lambda: {})
    monkeypatch.delenv("HUNTER_API_KEY", raising=False)
    res = await hunter_people("acme.example.com")
    assert res["configured"] is False and res["people"] == []
