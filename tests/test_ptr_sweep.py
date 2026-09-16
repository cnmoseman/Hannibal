"""PTR-sweep primitive — walks ASN prefixes, reverse-DNS the small ones, returns
unique registrable domains. Pure orchestration with injected IO."""
from __future__ import annotations

import asyncio

from src.osint.ptr_sweep import sweep_asn


def _mk_resolve(pfx_map):
    async def _fn(asn):
        return list(pfx_map.get(str(asn), []))
    return _fn


def _mk_ptr(ptr_map):
    async def _fn(ip):
        return ptr_map.get(ip, "")
    return _fn


def _run(**kw):
    return asyncio.run(sweep_asn(**kw))


# ── happy path ────────────────────────────────────────────────────────────
def test_sweeps_small_prefix_and_extracts_unique_domains():
    prefixes = {"64500": ["10.0.0.0/30"]}     # 2 usable hosts inside a small subnet
    ptrs = {
        "10.0.0.1": "web-a.acme.com",
        "10.0.0.2": "web-b.acme.com",
    }
    res = _run(asn="64500",
               resolve_prefixes=_mk_resolve(prefixes),
               ptr_lookup=_mk_ptr(ptrs))
    assert res["swept_prefixes"] == ["10.0.0.0/30"]
    assert res["skipped_prefixes"] == []
    assert [h["ptr"] for h in res["ips"]] == ["web-a.acme.com", "web-b.acme.com"]
    assert res["domains"] == ["acme.com"]      # both PTRs share the same apex
    assert res["lookups_run"] == 2


def test_large_prefix_is_skipped_not_truncated():
    """A /16 is 65k lookups — refusing beats returning a partial sweep."""
    prefixes = {"64500": ["10.0.0.0/16", "10.1.0.0/24"]}
    ptrs = {"10.1.0.1": "host.acme.com"}
    res = _run(asn="64500",
               resolve_prefixes=_mk_resolve(prefixes),
               ptr_lookup=_mk_ptr(ptrs))
    assert res["swept_prefixes"] == ["10.1.0.0/24"]
    assert res["skipped_prefixes"] == ["10.0.0.0/16"]


def test_max_prefixes_cap_limits_the_walk():
    prefixes = {"64500": ["10.0.0.0/29", "10.0.1.0/29", "10.0.2.0/29", "10.0.3.0/29"]}
    res = _run(asn="64500",
               resolve_prefixes=_mk_resolve(prefixes),
               ptr_lookup=_mk_ptr({}),
               max_prefixes=2)
    assert res["swept_prefixes"] == ["10.0.0.0/29", "10.0.1.0/29"]
    assert res["skipped_prefixes"] == ["10.0.2.0/29", "10.0.3.0/29"]


def test_total_lookup_cap_truncates_ips():
    prefixes = {"64500": ["10.0.0.0/24"]}      # 254 hosts
    seen: list[str] = []

    async def _ptr(ip):
        seen.append(ip)
        return ""

    res = _run(asn="64500",
               resolve_prefixes=_mk_resolve(prefixes),
               ptr_lookup=_ptr,
               total_lookup_cap=10)
    assert res["lookups_run"] == 10
    assert len(seen) == 10


def test_ignores_invalid_asn():
    res = _run(asn="not-a-number",
               resolve_prefixes=_mk_resolve({}),
               ptr_lookup=_mk_ptr({}))
    assert res["swept_prefixes"] == [] and res["ips"] == []


def test_ptr_failures_dont_kill_the_sweep():
    """One bad PTR lookup must not abort the batch — other IPs still land."""
    prefixes = {"64500": ["10.0.0.0/30"]}
    async def _flaky(ip):
        if ip == "10.0.0.1":
            raise RuntimeError("timeout")
        return "b.acme.com"

    res = _run(asn="64500",
               resolve_prefixes=_mk_resolve(prefixes),
               ptr_lookup=_flaky)
    ptrs = {h["ptr"] for h in res["ips"]}
    assert ptrs == {"b.acme.com"}
    assert res["domains"] == ["acme.com"]


def test_deduplicates_domains_across_hosts():
    prefixes = {"64500": ["10.0.0.0/29"]}       # 6 usable hosts
    ptrs = {f"10.0.0.{i}": f"h{i}.acme.com" for i in range(1, 7)}
    res = _run(asn="64500",
               resolve_prefixes=_mk_resolve(prefixes),
               ptr_lookup=_mk_ptr(ptrs))
    assert res["domains"] == ["acme.com"]
    assert len(res["ips"]) == 6


def test_asn_prefix_defaults_to_bare_number():
    """`AS64500` and `64500` and `as64500` all resolve the same lookup key."""
    prefixes = {"64500": ["10.0.0.0/30"]}
    res = _run(asn="AS64500",
               resolve_prefixes=_mk_resolve(prefixes),
               ptr_lookup=_mk_ptr({}))
    assert res["swept_prefixes"] == ["10.0.0.0/30"]
