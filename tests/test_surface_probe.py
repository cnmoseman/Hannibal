"""Surface probe wiring — asset_signals reader + probe orchestration (fake IO)."""
import asyncio
from datetime import datetime, timedelta, timezone

from src.scoring.extract import extract_signals, score_surface
from src.scoring.surface_probe import probe_surface

# Cert expiry is measured by the probe against the real wall clock (assess_tls uses
# datetime.now), so anchor the fixture to real now — a fixed date turns "90 days out"
# into "already inside the 30-day window" once the calendar passes it (time-bomb test).
NOW = datetime.now(timezone.utc)
_PW = '<form><input type="password"></form>'


# ── extract.py asset_signals reader (pure) ────────────────────────────────────
def test_asset_signals_merge_onto_host():
    agg = {"asset_signals": [
        {"host": "a.example.com", "signals": ["confirmed_takeover", "missing_sec_headers"]},
    ]}
    sig = extract_signals(agg, apex="example.com")
    assert sig["a.example.com"]["confirmed_takeover"] is True
    assert sig["a.example.com"]["missing_sec_headers"] is True


def test_asset_signals_default_host_is_apex():
    agg = {"asset_signals": [{"signals": ["dnssec_off"]}]}  # no host → apex
    sig = extract_signals(agg, apex="example.com")
    assert sig["example.com"]["dnssec_off"] is True


def test_asset_signals_flow_through_to_score():
    agg = {"asset_signals": [{"host": "vuln.example.com",
                              "signals": ["confirmed_takeover", "expired_tls"]}]}
    surface = score_surface(agg, apex="example.com")
    hosts = {a["host"]: a for a in surface["assets"]}
    assert hosts["vuln.example.com"]["score"] > 0


# ── probe orchestration (all IO faked) ────────────────────────────────────────
def _fakes(*, cname=None, body="", headers=None, status=200, tls_signals=None):
    async def page_fetch(url):
        return status, (headers or {}), body

    async def resolve_cname(host):
        return cname

    async def tls_gather(host):
        # facts that assess_tls reads; drive specific signals via caller
        na = NOW - timedelta(days=1) if (tls_signals and "expired_tls" in tls_signals) else NOW + timedelta(days=90)
        return dict(protocols=["TLSv1.3"], ciphers=[], not_after=na, key_bits=2048,
                    self_signed=False, is_wildcard=False, trusted=True)

    async def resolve_txt(name):
        return []

    async def has_dnssec(d):
        return False

    return dict(page_fetch=page_fetch, resolve_cname=resolve_cname, tls_gather=tls_gather,
                resolve_txt=resolve_txt, has_dnssec=has_dnssec)


def test_probe_collects_response_signals():
    fk = _fakes(headers={"server": "Apache/2.2.15"}, body="<title>Admin Login</title>" + _PW)
    out = asyncio.run(probe_surface(apex="example.com",
                                    web_urls=["https://app.example.com/admin"],
                                    subdomains=[], **fk))
    entry = next(e for e in out["asset_signals"] if e["host"] == "app.example.com")
    sigs = set(entry["signals"])
    # login form (https_auth), admin title (admin_titles + high_value_login), EOL Apache 2.2,
    # and missing security headers (none present) should all light up.
    assert {"https_auth", "admin_titles", "high_value_login",
            "eol_servers", "missing_sec_headers"} <= sigs


def test_probe_detects_takeover_on_bare_subdomain():
    fk = _fakes(cname="ghost.github.io",
                body="There isn't a GitHub Pages site here.", status=404)
    out = asyncio.run(probe_surface(apex="example.com", web_urls=[],
                                    subdomains=["blog.example.com"], **fk))
    entry = next(e for e in out["asset_signals"] if e["host"] == "blog.example.com")
    assert "confirmed_takeover" in entry["signals"]


def test_probe_mail_on_apex():
    fk = _fakes()
    out = asyncio.run(probe_surface(apex="example.com", web_urls=[], subdomains=[], **fk))
    assert out["mail"] and out["mail"][0]["dmarc_policy"] == "none"


def test_probe_empty_when_nothing_found():
    fk = _fakes(headers={"strict-transport-security": "max-age=1",
                         "content-security-policy": "x", "x-frame-options": "DENY",
                         "x-content-type-options": "nosniff"},
                body="<html>clean</html>")
    out = asyncio.run(probe_surface(apex="", web_urls=["https://clean.example.com/"],
                                    subdomains=[], **fk))
    assert out["asset_signals"] == [] and out["mail"] == []
