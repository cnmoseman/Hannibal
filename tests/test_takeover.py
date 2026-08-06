"""Subdomain-takeover detection — pure matching + injected-IO async check."""
import asyncio

import pytest

from src.osint.takeover import (
    FINGERPRINTS,
    Match,
    Verdict,
    check,
    match_service,
    match_takeover,
    render,
    signal_for,
)


# ── fingerprint table integrity ───────────────────────────────────────────────
def test_fingerprint_table_wellformed():
    assert FINGERPRINTS, "expected a non-empty fingerprint table"
    seen = set()
    for fp in FINGERPRINTS:
        assert fp.service and fp.service not in seen, f"blank/duplicate service {fp.service!r}"
        seen.add(fp.service)
        assert fp.cnames, f"{fp.service} has no cname patterns"
        # each entry must be verifiable somehow: a body fingerprint or nxdomain-dangling
        assert fp.fingerprints or fp.nxdomain, f"{fp.service} has no way to confirm"


# ── match_service ─────────────────────────────────────────────────────────────
def test_match_service_identifies_known_target():
    fp = match_service("myapp.github.io")
    assert fp is not None and fp.service == "github-pages"


def test_match_service_is_case_insensitive():
    assert match_service("MyBucket.S3.AMAZONAWS.COM") is not None


def test_match_service_ignores_first_party_cname():
    assert match_service("internal.corp.example.com") is None


# ── match_takeover (pure) ─────────────────────────────────────────────────────
def test_confirmed_via_body_fingerprint_github():
    m = match_takeover("x.github.io", "There isn't a GitHub Pages site here.", 404)
    assert m == Match(service="github-pages", confidence="confirmed", detail=m.detail)
    assert m.confidence == "confirmed"


def test_confirmed_via_body_fingerprint_s3():
    m = match_takeover("x.s3.amazonaws.com",
                       "<Error><Code>NoSuchBucket</Code></Error>", 404)
    assert m.service == "aws-s3" and m.confidence == "confirmed"


def test_known_service_but_claimed_page_is_safe():
    m = match_takeover("x.github.io", "<html>a normal live site</html>", 200)
    assert m.service == "github-pages" and m.confidence is None


def test_known_service_missing_page_is_potential():
    m = match_takeover("x.herokuapp.com", "some unrelated 404 body", 404)
    assert m.service == "heroku" and m.confidence == "potential"


def test_unknown_cname_is_no_match():
    m = match_takeover("app.internal.example.com", "whatever", 200)
    assert m.service is None and m.confidence is None


# ── signal_for (maps to scorer keys) ──────────────────────────────────────────
def test_signal_for_maps_to_scorer_keys():
    assert signal_for(Match("heroku", "confirmed", "")) == "confirmed_takeover"
    assert signal_for(Match("heroku", "potential", "")) == "potential_takeover"
    assert signal_for(Match(None, None, "")) is None


# ── async check (injected resolve_cname + fetch) ──────────────────────────────
def _resolver(mapping):
    async def _r(host):
        return mapping.get(host)
    return _r


def _fetcher(mapping):
    async def _f(url):
        return mapping.get(url, (None, ""))
    return _f


def test_check_confirms_dangling_github_pages():
    resolve = _resolver({"blog.example.com": "ghost-org.github.io"})
    fetch = _fetcher({"https://blog.example.com/":
                      (404, "There isn't a GitHub Pages site here.")})
    v = asyncio.run(check("blog.example.com", resolve_cname=resolve, fetch=fetch))
    assert isinstance(v, Verdict)
    assert v.host == "blog.example.com" and v.service == "github-pages"
    assert v.confidence == "confirmed" and v.cname == "ghost-org.github.io"


def test_check_no_cname_is_safe():
    resolve = _resolver({})  # host has no CNAME
    v = asyncio.run(check("www.example.com", resolve_cname=resolve, fetch=_fetcher({})))
    assert v.confidence is None and v.service is None


def test_check_cname_to_first_party_is_safe():
    resolve = _resolver({"a.example.com": "b.example.com"})
    v = asyncio.run(check("a.example.com", resolve_cname=resolve, fetch=_fetcher({})))
    assert v.confidence is None


def test_check_survives_fetch_failure():
    resolve = _resolver({"x.example.com": "x.herokuapp.com"})

    async def _boom(url):
        raise RuntimeError("connection refused")

    v = asyncio.run(check("x.example.com", resolve_cname=resolve, fetch=_boom))
    # known service, page unreachable → potential, not a crash
    assert v.service == "heroku" and v.confidence == "potential"


# ── render ────────────────────────────────────────────────────────────────────
def test_render_groups_confirmed_and_potential():
    verds = [
        Verdict("a.example.com", "a.github.io", "github-pages", "confirmed", "d"),
        Verdict("b.example.com", "b.herokuapp.com", "heroku", "potential", "d"),
        Verdict("c.example.com", None, None, None, "no CNAME"),
    ]
    out = render(verds)
    assert "[TAKEOVER]" in out
    assert "a.example.com" in out and "CONFIRMED" in out
    assert "b.example.com" in out and "POTENTIAL" in out
    # safe hosts are not noise in the grouped output
    assert "c.example.com" not in out


def test_render_empty():
    assert "no" in render([]).lower()
