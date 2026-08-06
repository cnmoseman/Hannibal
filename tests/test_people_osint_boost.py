"""People/email OSINT boost — closes the keyless-email-source gap that left Hannibal
harvesting ~15 people where discover found 233. Guards: the keyless email engines are
registered, and the multi-engine SERP parser reads both Bing and DuckDuckGo markup."""
from __future__ import annotations

from src.osint import api_services
from src.osint import people


# ── #1: keyless EMAIL search engines are registered ──────────────────────────
def test_keyless_email_engines_registered():
    ids = {s["id"] for s in api_services.KEYLESS_SOURCES}
    for engine in ("baidu", "yahoo", "brave", "thc"):
        assert engine in ids, f"{engine} missing from KEYLESS_SOURCES"
    # And they flow into the valid-source filter (auto-derived from keyless + keyed).
    for engine in ("baidu", "yahoo", "brave", "thc"):
        assert engine in api_services.VALID_SOURCE_IDS


def test_email_engines_on_by_default():
    """They must default-ON, else they never run and the fix is a no-op."""
    by_id = {s["id"]: s for s in api_services.KEYLESS_SOURCES}
    for engine in ("baidu", "yahoo", "brave", "thc"):
        assert by_id[engine].get("default", True) is True


# ── #4: the SERP parser reads both engines' markup ───────────────────────────
_BING = (
    '<li><h2><a href="https://www.linkedin.com/in/jane-doe">'
    'Jane Doe - Chief Security Officer - Acme | LinkedIn</a></h2></li>'
)
_DDG = (
    '<a class="result__a" href="https://linkedin.com/in/john-smith">'
    'John Smith - VP Engineering - Acme | LinkedIn</a>'
)


def test_parser_reads_bing_h2():
    out = people._parse_serp_linkedin(_BING)
    assert ("Jane Doe", "Chief Security Officer - Acme") in [(n, t) for n, t in out] or \
           any(n == "Jane Doe" for n, t in out)


def test_parser_reads_duckduckgo_anchor():
    out = people._parse_serp_linkedin(_DDG)
    assert any(n == "John Smith" for n, t in out)


def test_parser_dedupes_across_markup():
    # Same person appearing as both an <h2> and an <a> collapses to one.
    dupe = _BING + '<a href="x">Jane Doe - CSO | LinkedIn</a>'
    names = [n for n, _ in people._parse_serp_linkedin(dupe)]
    assert names.count("Jane Doe") == 1


def test_parser_ignores_non_linkedin():
    assert people._parse_serp_linkedin("<h2>Acme Corp - Official Site</h2>") == []


def test_bing_parser_backcompat_alias():
    assert people._parse_bing_linkedin is people._parse_serp_linkedin
