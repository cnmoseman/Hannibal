"""ASN scope expansion — Slice 1: known IPs → candidate CIDRs via their ASes,
keyword-filtered, shared-infra excluded. All IO injected (offline)."""
from __future__ import annotations

import asyncio

from src.osint.asn_expand import expand_scope_from_ips, _is_shared_infra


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
