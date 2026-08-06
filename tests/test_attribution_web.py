"""Gate tests for the AI judge's passive web access (src/osint/attribution_web.py).

The security guarantees — allowlist-only, never touch a target, no SSRF — are enforced in
`_gate`, so these lock that down without any real network I/O.
"""
import pytest

from src.osint import attribution_web as aw


# ── allowlist ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("url", [
    "https://dns.google/resolve?name=example.com&type=A",
    "https://crt.sh/?q=example.com&output=json",
    "https://api.certspotter.com/v1/issuances?domain=example.com",
    "https://rdap.verisign.com/com/v1/domain/example.com",
    "https://rdap.arin.net/registry/ip/1.1.1.1",
    "https://ipinfo.io/1.1.1.1/json",
    "https://api.whois.vu/?q=example.com",
    "https://viewdns.info/reversewhois/?q=Example+Inc",
    "https://data.iana.org/rdap/dns.json",
    "https://en.wikipedia.org/wiki/Example_Inc",
])
def test_allowlisted_sources_pass_the_apex_gate(url):
    host = aw._host_of(url)
    assert aw._apex_allowed(host), host


@pytest.mark.parametrize("host", [
    "evil.com", "example.com", "internal.corp", "attacker.net", "pastebin.com",
])
def test_non_allowlisted_hosts_are_refused(host):
    assert not aw._apex_allowed(host)


# ── target block (passive-only) ──────────────────────────────────────────────
def test_direct_fetch_of_a_target_is_refused_even_if_it_were_allowlisted():
    forbid = {"target.com", "seed.net"}
    assert aw._is_forbidden_target("target.com", forbid)
    assert aw._is_forbidden_target("www.target.com", forbid)     # subdomain too
    assert aw._is_forbidden_target("mail.seed.net", forbid)
    assert not aw._is_forbidden_target("crt.sh", forbid)


def test_asking_a_third_party_ABOUT_a_target_is_fine():
    # host is crt.sh (allowed); the target only appears as a query param → permitted.
    forbid = {"target.com"}
    assert aw._gate("https://crt.sh/?q=target.com&output=json", forbid) is None


def test_gate_blocks_a_target_host_with_a_clear_reason(monkeypatch):
    monkeypatch.setattr(aw, "_resolves_public", lambda h: True)
    err = aw._gate("https://target.com/about", {"target.com"})
    assert err and "passive-only" in err


# ── SSRF guard ───────────────────────────────────────────────────────────────
def test_private_addresses_are_not_public():
    assert not aw._public_ip("127.0.0.1")
    assert not aw._public_ip("10.0.0.5")
    assert not aw._public_ip("192.168.1.1")
    assert not aw._public_ip("169.254.1.1")
    assert aw._public_ip("1.1.1.1")
    assert aw._public_ip("8.8.8.8")


def test_allowlisted_host_that_resolves_private_is_refused(monkeypatch):
    # DNS-rebinding: an allow-listed name pointing at internal space must still fail.
    monkeypatch.setattr(aw, "_resolves_public", lambda h: False)
    err = aw._gate("https://ipinfo.io/10.0.0.1/json", set())
    assert err and "public address" in err


def test_scheme_must_be_http_s(monkeypatch):
    monkeypatch.setattr(aw, "_resolves_public", lambda h: True)
    assert "scheme" in (aw._gate("file:///etc/passwd", set()) or "")
    assert "scheme" in (aw._gate("ftp://ipinfo.io/x", set()) or "")


# ── end-to-end refusal path (no network) ─────────────────────────────────────
@pytest.mark.asyncio
async def test_passive_fetch_refuses_target_without_network():
    out = await aw.passive_fetch("https://target.com/", {"target.com"})
    assert out.startswith("[fetch refused]")


@pytest.mark.asyncio
async def test_passive_fetch_refuses_non_allowlisted_without_network(monkeypatch):
    monkeypatch.setattr(aw, "_resolves_public", lambda h: True)
    out = await aw.passive_fetch("https://evil.com/", set())
    assert out.startswith("[fetch refused]")
