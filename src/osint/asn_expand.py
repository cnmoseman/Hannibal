"""ASN scope expansion (Slice 1) — from known IPs to candidate scope CIDRs.

The manual workflow this automates: take the IPs you already know about, find the AS
routing each, keep the ASes whose org matches the engagement's scope keywords (default
'test'), skip shared hosting/CDN infra, and expand each kept AS to ALL its announced
prefixes — turning a handful of known IPs into the candidate IP ranges those test ASes
route.

Pure orchestration with injected IO so it's unit-testable offline. Defaults use Team
Cymru (IP→ASN, existing `_asn_for_ip`) and RIPEstat announced-prefixes (live BGP), with
ipverse, IRR (Internet Routing Registry via RIPE's REST search), and finally Hurricane
Electric (bgp.he.net) as keyless fallbacks. Produces review CANDIDATES only — it never
changes engagement scope itself (that's a later slice, operator-gated). Talks only to
Cymru / RIPEstat / GitHub / RIPE-DB / HE — never the target.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Awaitable, Callable, Optional

# CIDR regexes for scraping Hurricane Electric's AS pages (they have no JSON API,
# but render prefix tables as `X.X.X.X/YY` and `xxxx::/YY` text — grepping the HTML
# is stable across their UI redesigns because these strings still appear verbatim).
_CIDR_V4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
_CIDR_V6_RE = re.compile(r"\b[0-9a-fA-F:]+::[0-9a-fA-F:]*/\d{1,3}\b")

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


def extract_irr_prefixes(payload: dict | None) -> list[str]:
    """Extract route/route6 CIDRs from a RIPE-DB `search.json` response.

    RIPE mirrors every major IRR (RADb, APNIC, ARIN, LACNIC, AFRINIC, RIPE) into
    the same schema, so one query covers all six. The response shape is:
        {"objects": {"object": [{"attributes": {"attribute": [
            {"name": "route", "value": "1.2.3.0/24"}, ...
        ]}}, ...]}}
    We pull `route` and `route6` values, validate each with `ipaddress`, dedupe.
    Pure — unit-tests without a network.
    """
    if not isinstance(payload, dict):
        return []
    objects = (((payload.get("objects") or {}).get("object")) or [])
    seen: set[str] = set()
    out: list[str] = []
    for obj in objects:
        attrs = (((obj or {}).get("attributes") or {}).get("attribute")) or []
        for a in attrs:
            if not isinstance(a, dict):
                continue
            if a.get("name") not in ("route", "route6"):
                continue
            val = str(a.get("value") or "").strip()
            if not val or not _valid_cidr(val):
                continue
            net_s = str(ipaddress.ip_network(val, strict=False))
            if net_s in seen:
                continue
            seen.add(net_s)
            out.append(net_s)
    return out


# Isolate the AS's OWN originated-prefix tables. bgp.he.net also renders CIDRs
# for peers / IX participation / upstream transit elsewhere on the page; those are
# not this AS's announcements, so scanning the whole page would fold netblocks the
# target does not own into Scope Expansion. Prefer HE's `table_prefixes4/6` id
# anchors; fall back to the table that follows a "Prefixes v4/v6" heading.
_HE_PREFIX_TABLE_RE = re.compile(
    r'<table[^>]*id="table_prefixes[46]"[^>]*>(.*?)</table>', re.IGNORECASE | re.DOTALL)
_HE_PREFIX_HEADING_RE = re.compile(
    r'Prefixes\s*v[46].*?<table[^>]*>(.*?)</table>', re.IGNORECASE | re.DOTALL)


def extract_he_prefixes(html: str) -> list[str]:
    """Extract the AS's ANNOUNCED CIDRs from a bgp.he.net AS page's raw HTML.

    Only the originated-prefix tables are scanned — HE renders peer / IX / transit
    CIDRs elsewhere on the page, and those are not this AS's own announcements, so
    grepping the whole page pollutes Scope Expansion with netblocks the target does
    not own. Pulls both IPv4 (`X.X.X.X/YY`) and IPv6 (`xxxx::/YY`) matches from those
    tables, validates each with `ipaddress.ip_network`, drops the null / default
    routes (0.0.0.0/0, ::/0), and returns a dedup-preserving-order list. Pure — no
    IO, unit-tests without a network.
    """
    regions = _HE_PREFIX_TABLE_RE.findall(html) or _HE_PREFIX_HEADING_RE.findall(html)
    scoped = "\n".join(regions)
    seen: set[str] = set()
    out: list[str] = []
    for m in _CIDR_V4_RE.findall(scoped) + _CIDR_V6_RE.findall(scoped):
        try:
            net = ipaddress.ip_network(m, strict=False)
        except ValueError:
            continue
        # Skip default routes and unspecified nets — HE shows these in help/transit
        # summaries but they're never a real "scope candidate".
        if int(net.network_address) == 0 or net.prefixlen == 0:
            continue
        s = str(net)
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


async def _default_prefixes(asn: str) -> list[str]:
    from src.osint import http_client
    num = str(asn).lstrip("ASas")
    if not num.isdigit():
        return []
    # Live BGP first (RIPEstat announced-prefixes) — JSON, no key.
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
    # ipverse snapshot (GitHub) — static, v4-only, but very reliable for allocated ASes.
    try:
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(
                f"https://raw.githubusercontent.com/ipverse/asn-ip/master/as/{num}/ipv4-aggregated.txt",
                timeout=20)
            if r.status_code == 200:
                pfx = [ln.strip() for ln in r.text.splitlines()
                       if ln.strip() and not ln.startswith("#") and _valid_cidr(ln.strip())]
                if pfx:
                    return pfx
    except Exception:
        pass
    # IRR via RIPE-DB search — queries RADb / APNIC / ARIN / LACNIC / AFRINIC / RIPE
    # for route + route6 objects tied to this origin AS. IRR is authoritative registry
    # data (published by the AS operator) so it can surface prefixes RIPEstat's live
    # BGP misses (e.g. paperwork prefixes not currently announced).
    try:
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(
                "https://rest.db.ripe.net/search.json",
                params={
                    "query-string": f"AS{num}",
                    "type-filter": ["route", "route6"],
                    "flags": "no-referenced",
                    "source": ["RADB", "APNIC", "ARIN", "LACNIC", "AFRINIC", "RIPE"],
                },
                headers={"Accept": "application/json"},
                timeout=20)
            if r.status_code == 200:
                pfx = extract_irr_prefixes(r.json())
                if pfx:
                    return pfx
    except Exception:
        pass
    # Hurricane Electric (bgp.he.net) — HTML-only, but our http_client already sends
    # a browser UA so HE's default-curl block doesn't apply. We regex CIDRs out of
    # the page (both v4 and v6) — stable across HE redesigns because prefix strings
    # render verbatim regardless of surrounding markup.
    try:
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(f"https://bgp.he.net/AS{num}", timeout=20)
            if r.status_code == 200:
                return extract_he_prefixes(r.text)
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
