"""Security-header posture — pure header analysis + injected-fetch assess."""
import asyncio

from src.osint.security_headers import (
    HeaderPosture,
    analyze_headers,
    assess,
    render,
)

_ALL = {
    "strict-transport-security": "max-age=63072000",
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


def test_all_core_present_is_A_no_signal():
    r = analyze_headers(_ALL)
    assert r.grade == "A" and r.missing == () and r.signals == frozenset()


def test_all_missing_fires_signal_and_F():
    r = analyze_headers({})
    assert "missing_sec_headers" in r.signals and r.grade == "F"
    assert len(r.missing) == 4


def test_one_missing_does_not_fire_signal():
    hdrs = dict(_ALL)
    del hdrs["content-security-policy"]
    r = analyze_headers(hdrs)
    assert "missing_sec_headers" not in r.signals  # only 1 core missing
    assert r.grade == "B"


def test_two_missing_fires_signal():
    hdrs = dict(_ALL)
    del hdrs["content-security-policy"]
    del hdrs["x-frame-options"]
    r = analyze_headers(hdrs)
    assert "missing_sec_headers" in r.signals and r.grade == "C"


def test_header_lookup_is_case_insensitive():
    r = analyze_headers({"Strict-Transport-Security": "max-age=1",
                         "Content-Security-Policy": "x",
                         "X-Frame-Options": "DENY",
                         "X-Content-Type-Options": "nosniff"})
    assert r.grade == "A" and "missing_sec_headers" not in r.signals


def test_missing_names_are_human_readable():
    r = analyze_headers({})
    joined = " ".join(r.missing)
    assert "HSTS" in joined and "CSP" in joined


# ── assess (injected fetch) ───────────────────────────────────────────────────
def test_assess_uses_injected_fetch():
    async def _fetch(url):
        return 200, {}

    p = asyncio.run(assess("https://x.example.com/", fetch=_fetch))
    assert isinstance(p, HeaderPosture) and p.url == "https://x.example.com/"
    assert "missing_sec_headers" in p.signals


def test_assess_fetch_error_no_signal():
    async def _boom(url):
        raise RuntimeError("timeout")

    p = asyncio.run(assess("https://dead.example.com/", fetch=_boom))
    assert p.signals == frozenset()


# ── render ────────────────────────────────────────────────────────────────────
def test_render_has_grade_and_missing():
    async def _fetch(url):
        return 200, {"strict-transport-security": "max-age=1"}

    p = asyncio.run(assess("https://x.example.com/", fetch=_fetch))
    out = render(p)
    assert "[SECHEADERS]" in out and p.grade in out
