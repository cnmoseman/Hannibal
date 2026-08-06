"""ASN scope expansion (Slice 1) — from known IPs to candidate scope CIDRs.

The manual workflow this automates: take the IPs you already know about, find the AS
routing each, keep the ASes whose org matches the engagement's scope keywords (default
'test'), skip shared hosting/CDN infra, and expand each kept AS to ALL its announced
prefixes — turning a handful of known IPs into the candidate IP ranges those test ASes
route.

Pure orchestration with injected IO so it's unit-testable offline. Defaults use Team
Cymru (IP→ASN, existing `_asn_for_ip`) and RIPEstat announced-prefixes (live BGP), with
the ipverse snapshot as a keyless fallback. Produces review CANDIDATES only — it never
changes engagement scope itself (that's a later slice, operator-gated). Talks only to
Cymru / RIPEstat / GitHub — never the target.
"""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Awaitable, Callable, Optional

# Shared hosting / CDN orgs whose ASNs must NEVER be expanded — one customer IP behind
# them would otherwise pull in thousands of ranges we don't own. Matched as a substring
# of the AS org name (case-insensitive).
_SHARED_INFRA = (
    "cloudflare", "amazon", "aws", "akamai", "google", "microsoft", "azure", "fastly",
    "digitalocean", "linode", "ovh", "hetzner", "oracle", "gcore", "incapsula", "imperva",
    "sucuri", "stackpath", "cloudfront", "godaddy", "namecheap", "squarespace", "wix",
    "vercel", "netlify", "heroku", "leaseweb", "hostinger",
)

AsnResolve = Callable[[str], Awaitable[dict]]     # ip -> {asn, org, cc, prefix}
PrefixFetch = Callable[[str], Awaitable[list]]    # asn -> [cidr, ...]


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x.strip())
        return True
    except ValueError:
        return False


def _valid_cidr(x: str) -> bool:
    try:
        ipaddress.ip_network(x.strip(), strict=False)
        return True
    except ValueError:
        return False


def _is_shared_infra(org: str) -> bool:
    o = (org or "").lower()
    return any(s in o for s in _SHARED_INFRA)


def _matched_keyword(keywords, *fields) -> Optional[str]:
    """First keyword (case-insensitive) found across `fields`, or None."""
    blob = " ".join(f for f in fields if f).lower()
    for kw in keywords:
        if kw and kw.lower() in blob:
            return kw
    return None


async def _default_resolve(ip: str) -> dict:
    import httpx
    from src.osint.passive import _asn_for_ip
    async with httpx.AsyncClient() as c:
        return await _asn_for_ip(c, ip)


async def _default_prefixes(asn: str) -> list[str]:
    from src.osint import http_client
    num = str(asn).lstrip("ASas")
    if not num.isdigit():
        return []
    # Live BGP first (RIPEstat announced-prefixes), then the ipverse snapshot as fallback.
    try:
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(
                f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{num}",
                timeout=20)
            pfx = [p.get("prefix") for p in (r.json().get("data", {}) or {}).get("prefixes", [])]
            pfx = [p for p in pfx if p and _valid_cidr(p)]
            if pfx:
                return pfx
    except Exception:
        pass
    try:
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(
                f"https://raw.githubusercontent.com/ipverse/asn-ip/master/as/{num}/ipv4-aggregated.txt",
                timeout=20)
            if r.status_code == 200:
                return [ln.strip() for ln in r.text.splitlines()
                        if ln.strip() and not ln.startswith("#") and _valid_cidr(ln.strip())]
    except Exception:
        pass
    return []


async def expand_scope_from_ips(
    ips: list,
    keywords: tuple = ("test",),
    *,
    resolve_asn: Optional[AsnResolve] = None,
    fetch_prefixes: Optional[PrefixFetch] = None,
) -> dict:
    """Known IPs → candidate scope CIDRs via their ASes. Returns:
      {asns: [{asn, org, cc, matched_keyword, source_ips, prefixes}],
       candidates: [{cidr, asn, org, matched_keyword}],   # flat, for the review step
       skipped_cdn: [{asn, org}], unmatched: [{asn, org}], keywords: [...]}
    An empty `keywords` = no filter (expand every non-CDN ASN)."""
    resolve_asn = resolve_asn or _default_resolve
    fetch_prefixes = fetch_prefixes or _default_prefixes

    # 1) IP → ASN, grouping the source IPs under each AS (dedupe IPs).
    by_asn: dict = {}
    for ip in [i for i in dict.fromkeys(ips) if _is_ip(i)]:
        try:
            info = await resolve_asn(ip)
        except Exception:
            info = {}
        asn = str((info or {}).get("asn") or "").strip()
        if not asn:
            continue
        e = by_asn.setdefault(asn, {"asn": asn, "org": info.get("org", ""),
                                    "cc": info.get("cc", ""), "source_ips": []})
        e["source_ips"].append(ip)

    # 2) Keep keyword-matching ASes; drop shared hosting/CDN; note the rest for transparency.
    matched, skipped_cdn, unmatched = [], [], []
    for e in by_asn.values():
        if _is_shared_infra(e["org"]):
            skipped_cdn.append({"asn": e["asn"], "org": e["org"]})
            continue
        kw = _matched_keyword(keywords, e["org"]) if keywords else "(no filter)"
        if not kw:
            unmatched.append({"asn": e["asn"], "org": e["org"]})
            continue
        e["matched_keyword"] = kw
        matched.append(e)

    # 3) Expand matched ASes → all announced prefixes (concurrently).
    async def _expand(e):
        e["prefixes"] = sorted(set(await fetch_prefixes(e["asn"])))
        return e
    matched = list(await asyncio.gather(*[_expand(e) for e in matched])) if matched else []

    candidates = [
        {"cidr": p, "asn": e["asn"], "org": e["org"],
         "matched_keyword": e.get("matched_keyword", "")}
        for e in matched for p in e["prefixes"]
    ]
    return {
        "asns": matched,
        "candidates": candidates,
        "skipped_cdn": skipped_cdn,
        "unmatched": unmatched,
        "keywords": list(keywords),
    }
