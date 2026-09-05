"""Keyless attribution DISCOVERY feeders — all network injected (offline).

Verifies each feeder (cert-SAN + crt.sh ?O= pivot, same-nameserver, ASN co-tenancy, favicon),
the discover() contract (exclusion, union, never-raise, weight-0.0 provenance), and the
attribute() integration (discovery signals attach AFTER verify() and never flip a verdict).
Follows the injected-fake pattern from tests/test_attribution_cluster.py — pass object() as the
client and hand every feeder a fake IO callable.
"""
import asyncio
import base64
import types

import pytest

import src.osint.attribution as A
from src.osint import attribution_discover as D
from src.osint.attribution import CompanyIdentity, Signal, VERIFIED, NEEDS_REVIEW


# ── network fakes ───────────────────────────────────────────────────────────────
def _mk_crtsh(status_map, name_map):
    async def _ct(client, domain):
        return (status_map.get(domain, "ok"), set(name_map.get(domain, [])), [])
    return _ct


def _mk_doh(a_map=None, ns_map=None, calls=None):
    a_map = a_map or {}
    ns_map = ns_map or {}

    async def _doh(client, name, rtype):
        if calls is not None:
            calls.append((name, rtype))
        if rtype == "A":
            return list(a_map.get(name, []))
        if rtype == "NS":
            return list(ns_map.get(name, []))
        return []
    return _doh


def _mk_asn(ip_map):
    async def _asn(client, ip):
        return dict(ip_map.get(ip, {}))
    return _asn


def _mk_ptr(ip_map):
    async def _ptr(client, ip):
        return ip_map.get(ip, "")
    return _ptr


def _mk_prefixes(asn_map):
    async def _pf(asn):
        return list(asn_map.get(str(asn), []))
    return _pf


def _ident(names, domains):
    return CompanyIdentity.build(names, domains)


def _run(coro):
    return asyncio.run(coro)


# ── feeder (a): cert-SAN ─────────────────────────────────────────────────────────
def test_cert_san_shared_wildcard_and_noise(monkeypatch):
    # SAN sharing the seed -> candidate; wildcard normalized; seed + noise apex suppressed.
    async def _no_org(client, org):
        return set()
    monkeypatch.setattr(D, "_crtsh_by_org", _no_org)

    crtsh = _mk_crtsh({}, {"seed.com": {"www.alpha.com", "*.beta.com", "seed.com",
                                        "cdn.herokuapp.com"}})
    rows = _run(D._feed_cert_san(_ident(["ab"], ["seed.com"]), ["seed.com"],
                                 client=object(), crtsh=crtsh, certspotter=crtsh,
                                 exclude={"seed.com"}, max_per_feeder=50))
    apexes = {a for a, _e, _s in rows}
    assert apexes == {"alpha.com", "beta.com"}          # seed + herokuapp.com noise dropped
    assert all(s == "crt.sh" for _a, _e, s in rows)


def test_cert_san_falls_back_to_certspotter(monkeypatch):
    async def _no_org(client, org):
        return set()
    monkeypatch.setattr(D, "_crtsh_by_org", _no_org)

    crtsh = _mk_crtsh({"seed.com": "HTTP 503"}, {"seed.com": {"never.seen.com"}})
    certsp = _mk_crtsh({}, {"seed.com": {"api.gamma.com"}})
    rows = _run(D._feed_cert_san(_ident(["ab"], ["seed.com"]), ["seed.com"],
                                 client=object(), crtsh=crtsh, certspotter=certsp,
                                 exclude={"seed.com"}, max_per_feeder=50))
    assert {a for a, _e, _s in rows} == {"gamma.com"}   # crt.sh 503 -> certspotter used


def test_cert_san_respects_max_per_feeder(monkeypatch):
    async def _no_org(client, org):
        return set()
    monkeypatch.setattr(D, "_crtsh_by_org", _no_org)

    many = {f"h{i}.d{i}.com" for i in range(6)}
    crtsh = _mk_crtsh({}, {"seed.com": many})
    rows = _run(D._feed_cert_san(_ident(["ab"], ["seed.com"]), ["seed.com"],
                                 client=object(), crtsh=crtsh, certspotter=crtsh,
                                 exclude={"seed.com"}, max_per_feeder=2))
    assert len(rows) == 2


def test_crtsh_by_org_extracts_apexes():
    entries = [{"name_value": "www.pivoted.com\n*.pivoted.com"},
               {"name_value": "app.other.com"}]

    class _Resp:
        status_code = 200

        def json(self):
            return entries

    class _Client:
        async def get(self, url, **kw):
            assert "O=" in url
            return _Resp()

    apexes = _run(D._crtsh_by_org(_Client(), "metellus"))
    assert apexes == {"pivoted.com", "other.com"}


def test_org_pivot_skips_short_generic_names(monkeypatch):
    called = []

    async def _rec_org(client, org):
        called.append(org)
        return {"pivoted.com"}
    monkeypatch.setattr(D, "_crtsh_by_org", _rec_org)

    crtsh = _mk_crtsh({}, {"seed.com": set()})            # no shared-cert names
    # "ab" (len 2) skipped; "Metellus Corp" -> norm "metellus" (len 8) used.
    rows = _run(D._feed_cert_san(_ident(["ab", "Metellus Corp"], ["seed.com"]), ["seed.com"],
                                 client=object(), crtsh=crtsh, certspotter=crtsh,
                                 exclude={"seed.com"}, max_per_feeder=50))
    assert called == ["metellus"]                         # short generic name never queried
    assert ("pivoted.com", "cert subject O= matches 'metellus'", "crt.sh") in rows


# ── feeder (c): same nameserver ──────────────────────────────────────────────────
def test_same_ns_private_apex_and_managed_suppressed():
    doh = _mk_doh(ns_map={"seed.com": ["ns1.corp-dns.com", "ns2.corp-dns.com",
                                       "dns1.awsdns-53.org", "ns.seed.com"]})
    rows = _run(D._feed_same_ns(_ident(["ab"], ["seed.com"]), ["seed.com"],
                                client=object(), doh=doh, exclude={"seed.com"}))
    apexes = {a for a, _e, _s in rows}
    assert apexes == {"corp-dns.com"}                     # awsdns managed + ns.seed.com (seed) dropped
    assert all(s == "dns" for _a, _e, s in rows)


# ── feeder (d): ASN co-tenancy ───────────────────────────────────────────────────
def test_asn_cotenancy_noncloud_ptr_sweep():
    doh = _mk_doh(a_map={"seed.com": ["203.0.113.5"]})
    asn = _mk_asn({"203.0.113.5": {"asn": "64500", "org": "Metellus Financial"}})
    ptr = _mk_ptr({"203.0.113.1": "host1.cotenant.com", "203.0.113.2": ""})   # a miss = no crash
    prefixes = _mk_prefixes({"64500": ["203.0.113.0/30"]})
    rows = _run(D._feed_asn_cotenancy(_ident(["ab"], ["seed.com"]), ["seed.com"],
                                      client=object(), doh=doh, asn_for_ip=asn, ptr_lookup=ptr,
                                      prefixes_fetch=prefixes, exclude={"seed.com"}, max_asn_ptr=256))
    apexes = {a for a, _e, _s in rows}
    assert apexes == {"cotenant.com"}
    ev = next(e for a, e, _s in rows if a == "cotenant.com")
    assert "AS64500" in ev


def test_asn_cotenancy_cloud_asn_skipped():
    doh = _mk_doh(a_map={"seed.com": ["1.2.3.4"]})
    asn = _mk_asn({"1.2.3.4": {"asn": "13335", "org": "Cloudflare, Inc."}})   # noise ASN
    ptr = _mk_ptr({})
    prefixes = _mk_prefixes({"13335": ["1.2.3.0/30"]})
    rows = _run(D._feed_asn_cotenancy(_ident(["ab"], ["seed.com"]), ["seed.com"],
                                      client=object(), doh=doh, asn_for_ip=asn, ptr_lookup=ptr,
                                      prefixes_fetch=prefixes, exclude={"seed.com"}, max_asn_ptr=256))
    assert rows == set()


def test_asn_cotenancy_shared_infra_org_skipped():
    doh = _mk_doh(a_map={"seed.com": ["5.6.7.8"]})
    asn = _mk_asn({"5.6.7.8": {"asn": "64600", "org": "Amazon Data Services"}})  # shared_infra token
    prefixes = _mk_prefixes({"64600": ["5.6.7.0/30"]})
    rows = _run(D._feed_asn_cotenancy(_ident(["ab"], ["seed.com"]), ["seed.com"],
                                      client=object(), doh=doh, asn_for_ip=asn, ptr_lookup=_mk_ptr({}),
                                      prefixes_fetch=prefixes, exclude={"seed.com"}, max_asn_ptr=256))
    assert rows == set()


def test_hosts_from_prefixes_bounds():
    # Oversized announced space -> None (skip); small prefix -> capped host list.
    assert D._hosts_from_prefixes(["10.0.0.0/8"], 256) is None
    hosts = D._hosts_from_prefixes(["198.51.100.0/24"], 5)
    assert len(hosts) == 5
    assert hosts[0] == "198.51.100.1"
    assert D._hosts_from_prefixes(["not-a-cidr"], 256) == []


# ── feeder (b): favicon (active + Shodan-key gated, default OFF) ──────────────────
def test_favicon_off_does_not_fetch(monkeypatch):
    calls = []

    async def _get(client, url):
        calls.append(url)
        return b"icon"
    monkeypatch.setattr(D, "_mmh3", types.SimpleNamespace(hash=lambda b: 111))

    rows = _run(D._feed_favicon(["seed.com"], client=object(), http_get=_get, shodan_key="k",
                                active_favicon=False, exclude=set(), max_per_feeder=50))
    assert rows == set()
    assert calls == []                                    # OFF -> no active fetch at all


def test_favicon_shodan_pivot_yields_candidates(monkeypatch):
    monkeypatch.setattr(D, "_mmh3", types.SimpleNamespace(hash=lambda b: 12345))

    async def _get(client, url):
        return b"iconbytes"

    async def _hosts(client, key, fhash):
        assert fhash == 12345
        return {"www.faviconmatch.com"}
    monkeypatch.setattr(D, "_shodan_favicon_hosts", _hosts)

    rows = _run(D._feed_favicon(["seed.com"], client=object(), http_get=_get, shodan_key="k",
                                active_favicon=True, exclude={"seed.com"}, max_per_feeder=50))
    apexes = {a for a, _e, _s in rows}
    assert apexes == {"faviconmatch.com"}
    apex, evidence, server = next(iter(rows))
    assert "12345" in evidence
    assert server == "shodan"


def test_favicon_no_key_produces_no_candidates(monkeypatch):
    monkeypatch.setattr(D, "_mmh3", types.SimpleNamespace(hash=lambda b: 999))

    async def _get(client, url):
        return b"iconbytes"
    rows = _run(D._feed_favicon(["seed.com"], client=object(), http_get=_get, shodan_key="",
                                active_favicon=True, exclude=set(), max_per_feeder=50))
    assert rows == set()                                  # no key -> hash logged only, no candidate


def test_favicon_hash_matches_shodan_convention():
    # Regression-lock the Shodan convention: MIME-wrapped base64 (base64.encodebytes) hashed by
    # signed murmur3_x86_32. Requires the optional mmh3 dep; skip cleanly when absent.
    if D._mmh3 is None:
        pytest.skip("mmh3 not installed")
    import mmh3
    data = b"A" * 200                                     # long enough that encodebytes != b64encode
    assert D._favicon_hash(data) == mmh3.hash(base64.encodebytes(data))
    # And it is the WRAPPED variant, not plain base64 (that is the Shodan convention).
    assert D._favicon_hash(data) != mmh3.hash(base64.b64encode(data))


# ── discover() contract ──────────────────────────────────────────────────────────
def test_discover_excludes_identity_and_seeds_and_unions(monkeypatch):
    async def _no_org(client, org):
        return set()
    monkeypatch.setattr(D, "_crtsh_by_org", _no_org)

    ident = _ident(["ab"], ["seed.com", "owned.com"])     # both are identity domains
    # cert-SAN and same-NS both surface shared.com -> unioned into two signals on one apex.
    crtsh = _mk_crtsh({}, {"seed.com": {"www.shared.com", "owned.com", "seed.com"},
                           "owned.com": set()})
    doh = _mk_doh(ns_map={"seed.com": ["ns1.shared.com"], "owned.com": []})
    found = _run(D.discover(ident, ["seed.com", "owned.com"], client=object(),
                            crtsh=crtsh, certspotter=crtsh, doh=doh,
                            asn_for_ip=_mk_asn({}), ptr_lookup=_mk_ptr({}),
                            prefixes_fetch=_mk_prefixes({})))
    assert set(found) == {"shared.com"}                   # identity domains + seeds excluded
    sources = {s.source for s in found["shared.com"]}
    assert sources == {"disco_cert_san", "disco_same_ns"}
    assert all(s.weight == 0.0 for s in found["shared.com"])
    assert all(s.source_server for s in found["shared.com"])


def test_discover_is_never_raise_when_a_feeder_fails(monkeypatch):
    async def _no_org(client, org):
        return set()
    monkeypatch.setattr(D, "_crtsh_by_org", _no_org)

    async def _boom_crtsh(client, domain):
        raise RuntimeError("crt.sh down")

    doh = _mk_doh(ns_map={"seed.com": ["ns1.corp-dns.com"]})
    found = _run(D.discover(_ident(["ab"], ["seed.com"]), ["seed.com"], client=object(),
                            crtsh=_boom_crtsh, certspotter=_boom_crtsh, doh=doh,
                            asn_for_ip=_mk_asn({}), ptr_lookup=_mk_ptr({}),
                            prefixes_fetch=_mk_prefixes({})))
    assert set(found) == {"corp-dns.com"}                 # cert feeder crashed; same-NS survived
    assert found["corp-dns.com"][0].source == "disco_same_ns"


# ── attribute() integration ──────────────────────────────────────────────────────
def test_attribute_attaches_discovery_signals_without_key(monkeypatch):
    async def rdap(domain):
        recs = {
            "ally.com": {"found": True, "source_server": "rdap.x", "emails": [], "nameservers": [],
                         "contacts": {"registrant": {"org": "Metellus Financial"}}},
        }
        r = {"domain": domain, "found": False}
        r.update(recs.get(domain, {}))
        return r

    async def whois(domain):
        return {"raw": "", "parsed": {}}

    async def fake_discover(identity, seeds, *, client, **kw):
        return {
            "ally.com": [Signal("disco_cert_san", "shares a cert with seed.com", 0.0, "crt.sh")],
            "found.com": [Signal("disco_same_ns", "seed seed.com uses private NS ns.found.com -> found.com",
                                 0.0, "dns")],
        }
    monkeypatch.setattr(D, "discover", fake_discover)

    async def run():
        return [ev async for ev in A.attribute(owner_name="Metellus Financial", seeds=["seed.com"],
                                               rdap=rdap, whois=whois, wx_key="")]
    events = asyncio.run(run())
    cands = {e["domain"]: e for e in events if e["type"] == "candidate"}

    # (1) the discovery provenance signal is attached to the streamed candidate.
    assert any(s["source"] == "disco_cert_san" for s in cands["ally.com"]["signals"])
    # ally.com verifies from its OWN registration (org match) — discovery didn't create that.
    assert cands["ally.com"]["verdict"] == VERIFIED
    # (2) a discovery-only apex with no registration match stays NEEDS_REVIEW: the weight-0.0
    #     signal is visible but never flips the verdict to VERIFIED.
    assert cands["found.com"]["verdict"] == NEEDS_REVIEW
    assert cands["found.com"]["score"] == 0.0
    assert any(s["source"] == "disco_same_ns" for s in cands["found.com"]["signals"])
    # (3) the reworded keyless info event appears (still names WhoisXML, now advertises feeders).
    assert any(e["type"] == "info" and "WhoisXML" in e.get("message", "")
               and "keyless feeders" in e.get("message", "") for e in events)


def test_attribute_runs_keyless_feeders_even_with_a_whoisxml_key(monkeypatch):
    """M1/M2: a configured WhoisXML key must AUGMENT, not replace, the keyless feeders — the
    keyless candidates still surface and merge with the keyed reverse-WHOIS results, and the
    favicon flag + any Shodan key are threaded through to discover()."""
    seen = {}

    async def rdap(domain):
        return {"domain": domain, "found": False, "emails": [], "nameservers": [], "contacts": {}}

    async def whois(domain):
        return {"raw": "", "parsed": {}}

    async def reverse_whois(term, key):
        return {"domains": ["keyed.com"], "term": term}   # the keyed path finds keyed.com

    async def fake_discover(identity, seeds, *, client, shodan_key="", active_favicon=False, **kw):
        seen["shodan_key"] = shodan_key
        seen["active_favicon"] = active_favicon
        return {"keyless.com": [Signal("disco_cert_san", "shares a cert with seed.com", 0.0, "crt.sh")]}
    monkeypatch.setattr(D, "discover", fake_discover)
    monkeypatch.setattr("src.osint.passive._api_key",
                        lambda name, env: "SHODANKEY" if name == "shodan_api_key" else "")

    async def run():
        return [ev async for ev in A.attribute(
            owner_name="Acme", seeds=["seed.com"], rdap=rdap, whois=whois,
            reverse_whois=reverse_whois, wx_key="WXKEY", active_favicon=True)]

    events = asyncio.run(run())
    cands = {e["domain"] for e in events if e["type"] == "candidate"}
    assert "keyed.com" in cands and "keyless.com" in cands   # keyed + keyless MERGED
    assert seen == {"shodan_key": "SHODANKEY", "active_favicon": True}
    # with a key configured, the "needs a WhoisXML API key" info line is NOT emitted
    assert not any(e["type"] == "info" and "needs a WhoisXML" in e.get("message", "")
                   for e in events)
