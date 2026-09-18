"""PTR-sweep an ASN: walk its announced prefixes, reverse-DNS every host in the small
ones, extract registrable domains — a passive, keyless discovery path for hostnames
tied to an AS whose registry name matches the target.

Bounded by design: sweeping a /16 is 65,536 lookups, so this module refuses anything
larger than the configured max prefix length (default /24 → 256 hosts). Multiple caps
stack — `max_prefixes`, `max_ips_per_prefix`, `total_lookup_cap` — so a big AS can't
blow up the discovery pipeline.

Pure orchestration with injected IO: `resolve_prefixes(asn) -> [cidr...]` and
`ptr_lookup(ip) -> ptr_name`. Tests drive both with in-memory fakes.
"""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Awaitable, Callable, Optional

from src.osint.active_probe import registrable_domain

ResolvePrefixes = Callable[[str], Awaitable[list]]     # asn -> [cidr, ...]
PtrLookup = Callable[[str], Awaitable[str]]             # ip  -> ptr name (or "")


_DEFAULTS = {
    "max_prefix_len_v4": 24,   # /24 = 256 hosts — sweep-friendly
    "max_prefix_len_v6": 120,  # /120 = 256 hosts
    "max_prefixes": 5,
    "max_ips_per_prefix": 256,
    "total_lookup_cap": 512,
    "concurrency": 32,
}


def _iter_hosts(cidr: str, cap: int) -> list[str]:
    """Yield up to `cap` host addresses from `cidr`. Includes network/broadcast for
    small subnets (a /31 or /32 has no split); truncates larger ones."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    if net.num_addresses == 1:
        return [str(net.network_address)]
    if net.num_addresses <= 2:
        return [str(net.network_address), str(net.broadcast_address)][:cap]
    out: list[str] = []
    for h in net.hosts():
        out.append(str(h))
        if len(out) >= cap:
            break
    return out


def _prefix_sweepable(cidr: str, *, max_v4: int, max_v6: int) -> bool:
    """True when the prefix is small enough to sweep. Anything larger than the caps
    is skipped rather than truncated — a partial sweep of a /16 is noise."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if net.version == 4:
        return net.prefixlen >= max_v4
    return net.prefixlen >= max_v6


async def sweep_asn(
    asn: str,
    *,
    resolve_prefixes: ResolvePrefixes,
    ptr_lookup: PtrLookup,
    max_prefix_len_v4: int = _DEFAULTS["max_prefix_len_v4"],
    max_prefix_len_v6: int = _DEFAULTS["max_prefix_len_v6"],
    max_prefixes: int = _DEFAULTS["max_prefixes"],
    max_ips_per_prefix: int = _DEFAULTS["max_ips_per_prefix"],
    total_lookup_cap: int = _DEFAULTS["total_lookup_cap"],
    concurrency: int = _DEFAULTS["concurrency"],
) -> dict:
    """Walk `asn`'s prefixes, PTR-sweep the small ones under the caps, return findings.

    Result shape:
        {
          "asn": <str>,
          "swept_prefixes": [cidr, ...],       # what actually got looked up
          "skipped_prefixes": [cidr, ...],     # too large or over the max_prefixes cap
          "ips": [{ip, ptr}, ...],             # non-empty PTR hits only
          "domains": [apex, ...],              # unique registrable_domains from ptrs
          "lookups_run": <int>,                # total PTR lookups issued
        }
    """
    num = str(asn).lstrip("ASas").strip()
    result: dict = {
        "asn": num, "swept_prefixes": [], "skipped_prefixes": [],
        "ips": [], "domains": [], "lookups_run": 0,
    }
    if not num.isdigit():
        return result

    prefixes: list[str] = []
    try:
        prefixes = list(await resolve_prefixes(num))
    except Exception:
        return result

    swept: list[str] = []
    skipped: list[str] = []
    for cidr in prefixes:
        if not _prefix_sweepable(cidr, max_v4=max_prefix_len_v4, max_v6=max_prefix_len_v6):
            skipped.append(cidr)
            continue
        if len(swept) >= max_prefixes:
            skipped.append(cidr)
            continue
        swept.append(cidr)
    result["swept_prefixes"] = swept
    result["skipped_prefixes"] = skipped

    if not swept:
        return result

    ips_to_sweep: list[str] = []
    for cidr in swept:
        ips_to_sweep.extend(_iter_hosts(cidr, max_ips_per_prefix))
    ips_to_sweep = ips_to_sweep[:total_lookup_cap]

    sem = asyncio.Semaphore(max(1, concurrency))

    async def _one(ip: str) -> tuple[str, str]:
        async with sem:
            try:
                ptr = (await ptr_lookup(ip)) or ""
            except Exception:
                ptr = ""
        return ip, ptr.strip().rstrip(".").lower()

    hits: list[dict] = []
    apex_seen: set[str] = set()
    apex_list: list[str] = []
    for ip, ptr in await asyncio.gather(*[_one(i) for i in ips_to_sweep]):
        if not ptr:
            continue
        hits.append({"ip": ip, "ptr": ptr})
        apex = registrable_domain(ptr)
        if apex and apex not in apex_seen:
            apex_seen.add(apex)
            apex_list.append(apex)

    result["ips"] = hits
    result["domains"] = apex_list
    result["lookups_run"] = len(ips_to_sweep)
    return result


async def _default_resolve_prefixes(asn: str) -> list[str]:
    from src.osint.asn_expand import _default_prefixes
    return await _default_prefixes(asn)


async def sweep_asn_default(asn: str, **overrides) -> dict:
    """Real-network wrapper — resolve_prefixes and ptr_lookup wired to the passive stack.

    One HTTP client is opened for the whole sweep and shared across every PTR lookup
    (up to `total_lookup_cap` of them), instead of constructing/tearing down a client
    per IP — so the connection pool and keep-alive are actually reused."""
    from src.osint import http_client, passive
    async with http_client.async_client() as c:
        return await sweep_asn(
            asn,
            resolve_prefixes=_default_resolve_prefixes,
            ptr_lookup=lambda ip: passive._ptr_lookup(c, ip),
            **overrides,
        )


__all__ = ["sweep_asn", "sweep_asn_default"]
