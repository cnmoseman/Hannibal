"""ASN scope expansion — Slice 1: known IPs → candidate CIDRs via their ASes,
keyword-filtered, shared-infra excluded. All IO injected (offline)."""
from __future__ import annotations

import asyncio

from src.osint.asn_expand import (expand_scope_from_ips, extract_he_prefixes,
                                   extract_irr_prefixes, _is_shared_infra)


# Fake IP→ASN table and ASN→prefixes table for deterministic, offline tests.
_ASN = {
    "10.0.0.1": {"asn": "64500", "org": "ACME Test Labs", "cc": "US", "prefix": "10.0.0.0/24"},
    "10.0.0.2": {"asn": "64500", "org": "ACME Test Labs", "cc": "US", "prefix": "10.0.0.0/24"},
    "20.0.0.1": {"asn": "64501", "org": "ACME Production", "cc": "US", "prefix": "20.0.0.0/24"},
    "30.0.0.1": {"asn": "13335", "org": "Cloudflare, Inc.", "cc": "US", "prefix": "30.0.0.0/24"},
}
_PFX = {
    "64500": ["1.2.3.0/24", "1.2.4.0/24"],
    "64501": ["20.0.0.0/22"],
}


async def _resolve(ip):
    return _ASN.get(ip, {})


async def _prefixes(asn):
    return _PFX.get(str(asn), [])


def _run(ips, keywords=("test",)):
    return asyncio.run(expand_scope_from_ips(
        ips, keywords, resolve_asn=_resolve, fetch_prefixes=_prefixes))


def test_expands_test_asn_to_its_prefixes():
    r = _run(["10.0.0.1", "10.0.0.2", "20.0.0.1"])
    # Only the 'test' AS (64500) is expanded; its two source IPs are grouped.
    assert [a["asn"] for a in r["asns"]] == ["64500"]
    assert r["asns"][0]["source_ips"] == ["10.0.0.1", "10.0.0.2"]
    assert {c["cidr"] for c in r["candidates"]} == {"1.2.3.0/24", "1.2.4.0/24"}
    assert all(c["matched_keyword"] == "test" for c in r["candidates"])
    # The production AS didn't match the keyword — surfaced as unmatched, not expanded.
    assert {u["asn"] for u in r["unmatched"]} == {"64501"}


def test_shared_infra_never_expanded():
    r = _run(["30.0.0.1"], keywords=())          # even with NO keyword filter…
    assert r["candidates"] == []                 # …Cloudflare is skipped
    assert r["skipped_cdn"][0]["asn"] == "13335"


def test_no_keyword_filter_expands_all_non_cdn():
    r = _run(["10.0.0.1", "20.0.0.1"], keywords=())
    assert {a["asn"] for a in r["asns"]} == {"64500", "64501"}   # both real ASes expanded
    assert r["unmatched"] == []


def test_custom_keyword_matches_org():
    r = _run(["20.0.0.1"], keywords=("production",))
    assert [a["asn"] for a in r["asns"]] == ["64501"]
    assert {c["cidr"] for c in r["candidates"]} == {"20.0.0.0/22"}


def test_ignores_non_ip_and_unresolvable():
    r = _run(["not-an-ip", "10.0.0.1", "99.99.99.99"])   # 99.. unresolvable → skipped
    assert [a["asn"] for a in r["asns"]] == ["64500"]


def test_shared_infra_matcher():
    assert _is_shared_infra("Cloudflare, Inc.")
    assert _is_shared_infra("Amazon.com, Inc.")
    assert not _is_shared_infra("ACME Test Labs")


# ── Hurricane Electric HTML → CIDR extractor ────────────────────────────────
# Realistic-shape HE snippet: a v4 and v6 prefix table plus incidental prefixes
# in prose (transit summary, IX participation), a bogus/malformed hit, and a
# default-route mention that HE surfaces in "top origins" boxes.
_HE_HTML = """
<html><body>
<h2>Prefixes v4</h2>
<table>
<tr><td>1.2.3.0/24</td><td>ACME Test Labs</td></tr>
<tr><td>1.2.4.0/23</td><td>ACME Test Labs</td></tr>
<tr><td>1.2.3.0/24</td><td>duplicate row from a diff view</td></tr>
</table>
<h2>Prefixes v6</h2>
<table>
<tr><td>2001:db8::/32</td><td>ACME Test Labs</td></tr>
</table>
<p>Transit provider default: 0.0.0.0/0 shown for context.</p>
<p>Malformed example: 999.0.0.0/8 (should be dropped by validation).</p>
<p>Peering partner mentioned inline: 5.6.7.0/24.</p>
</body></html>
"""


def test_he_extractor_pulls_v4_and_v6_and_dedupes():
    out = extract_he_prefixes(_HE_HTML)
    # Only the announced-prefix tables — v4 then v6, order-preserving, deduped.
    # The inline peering-partner CIDR (in prose, not a prefix table) is excluded.
    assert out == ["1.2.3.0/24", "1.2.4.0/23", "2001:db8::/32"]


def test_he_extractor_drops_defaults_and_invalid():
    out = extract_he_prefixes(_HE_HTML)
    assert "0.0.0.0/0" not in out
    assert "999.0.0.0/8" not in out       # invalid octet — ipaddress rejects
    assert "::/0" not in out


def test_he_extractor_excludes_non_announced_prefixes():
    # Peer / transit CIDRs HE renders OUTSIDE the originated-prefix tables must not
    # leak into scope candidates (the target does not announce them).
    out = extract_he_prefixes(_HE_HTML)
    assert "5.6.7.0/24" not in out        # inline "peering partner" mention


def test_he_extractor_empty_input():
    assert extract_he_prefixes("") == []
    assert extract_he_prefixes("<html>no cidrs here</html>") == []


# ── IRR (RIPE-DB search) → CIDR extractor ──────────────────────────────────
# Real RIPE-DB search.json shape: a list of objects, each with attributes that
# include the `route`/`route6` and its `origin`. Multi-source: RADb, APNIC, etc.
_IRR_RESPONSE = {
    "objects": {
        "object": [
            {"type": "route", "source": {"id": "RADB"}, "attributes": {"attribute": [
                {"name": "route", "value": "1.2.3.0/24"},
                {"name": "origin", "value": "AS64500"},
                {"name": "descr", "value": "ACME registered"},
            ]}},
            {"type": "route", "source": {"id": "APNIC"}, "attributes": {"attribute": [
                {"name": "route", "value": "1.2.4.0/23"},
                {"name": "origin", "value": "AS64500"},
            ]}},
            {"type": "route6", "source": {"id": "RIPE"}, "attributes": {"attribute": [
                {"name": "route6", "value": "2001:db8::/32"},
                {"name": "origin", "value": "AS64500"},
            ]}},
            # Duplicate of first — dedupe.
            {"type": "route", "source": {"id": "RIPE"}, "attributes": {"attribute": [
                {"name": "route", "value": "1.2.3.0/24"},
                {"name": "origin", "value": "AS64500"},
            ]}},
            # Non-route attribute — ignore.
            {"type": "aut-num", "attributes": {"attribute": [
                {"name": "aut-num", "value": "AS64500"},
            ]}},
        ]
    }
}


def test_irr_extractor_pulls_route_and_route6_and_dedupes():
    out = extract_irr_prefixes(_IRR_RESPONSE)
    # Order-preserving, dedupe, v4 + v6 both surface.
    assert out == ["1.2.3.0/24", "1.2.4.0/23", "2001:db8::/32"]


def test_irr_extractor_handles_bad_shapes():
    assert extract_irr_prefixes(None) == []
    assert extract_irr_prefixes({}) == []
    # Missing objects wrapper — degrade cleanly.
    assert extract_irr_prefixes({"foo": "bar"}) == []
    # Invalid CIDR value — drop it.
    bad = {"objects": {"object": [{"attributes": {"attribute": [
        {"name": "route", "value": "not-a-cidr"},
    ]}}]}}
    assert extract_irr_prefixes(bad) == []
