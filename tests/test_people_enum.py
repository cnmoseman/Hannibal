"""Tests for the CrossLinked-style employee enumeration (Bing parse + email permute)."""
from src.osint.people import (
    _parse_bing_linkedin, _infer_email_format, _split_name, hunter_people,
)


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
