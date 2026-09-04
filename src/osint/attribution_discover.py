"""Keyless attribution DISCOVERY feeders (the Phase-2 pivots).

attribution.py's discovery half was reverse-WHOIS only (WhoisXML, key-gated): an operator
with no key got zero candidates even though the whole VERIFY half runs fine on anything it
is handed. This module fills that gap with KEYLESS candidate-apex feeders, so verification
runs on real candidates with no API key at all.

Every feeder is:
  * injectable — each network dependency is a parameter defaulting to the real passive
    helper, so the module is unit-testable fully offline;
  * never-raise — one source outage yields FEWER candidates, never an exception (the whole
    fan-out is gathered under a per-feeder try/except).

Feeders:
  (a) cert-SAN         — FULLY KEYLESS, highest value. crt.sh / certspotter SANs that share a
                         seed's certificate, plus a crt.sh ?O=<org> subject pivot.
  (c) same-nameserver  — KEYLESS. A seed's PRIVATE (non-managed) NS apex is itself an
                         org-owned domain (e.g. ns1.corp-dns.com -> corp-dns.com).
  (d) ASN co-tenancy   — KEYLESS, HARD-BOUNDED. PTR-sweep a seed's ASN prefixes, but only for
                         a genuinely org-owned (non-cloud / non-CDN) ASN of bounded size.
  (b) favicon          — KEYLESS-TO-COMPUTE, but ACTIVE + Shodan-key gated (default OFF). The
                         hash is an ACTIVE fetch to the seed (Rule-1 authorization) and the
                         host-pivot needs a Shodan key; without a key it only reports the hash.

A discovered apex carries a weight-0.0 provenance `Signal` (source `disco_*`) — it explains
WHY a domain surfaced but NEVER contributes to a verdict. Discovery finds; verification judges.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
from urllib.parse import quote

from src.osint import asn_expand, attribution_cluster, passive
from src.osint.active_probe import registrable_domain
from src.osint.attribution import (
    W_DISCOVERY,
    CompanyIdentity,
    Signal,
    _is_managed_ns,
)

log = logging.getLogger(__name__)

# ── tuning constants ──────────────────────────────────────────────────────────
_MIN_ORG_LEN = 4          # crt.sh ?O= generic-name guard (a 3-char org over-matches)
_ASN_PTR_CONC = 8         # concurrency cap for the ASN PTR sweep
_MAX_ASN_SPACE = 65536    # skip an ASN whose announced space exceeds this many addrs (~a /16)
_FAVICON_TIMEOUT = 10.0

# Shodan-convention favicon hashing needs mmh3. It is an OPTIONAL dependency: absent, feeder
# (b) simply no-ops (it is off by default anyway). Never a hard requirement.
try:  # pragma: no cover - trivial import guard
    import mmh3 as _mmh3
except ImportError:  # pragma: no cover
    _mmh3 = None


# ── helpers ───────────────────────────────────────────────────────────────────
def _apex_of(name: str) -> str:
    """Registrable apex for a SAN / hostname, stripping a leading wildcard or dot
    ('*.x.com' and '.x.com' both reduce to x.com)."""
    n = (name or "").strip().lower().lstrip("*").lstrip(".").rstrip(".")
    return registrable_domain(n) if n else ""


def _favicon_hash(data: bytes) -> int:
    """The Shodan-convention favicon hash: mmh3 (murmur3 x86_32, signed) over the MIME-wrapped
    base64 of the icon bytes. `base64.encodebytes` inserts a newline every 76 chars plus a
    trailing newline — that wrapped form is exactly what Shodan hashes, so this reproduces
    `http.favicon.hash:<h>`. Raises if mmh3 is unavailable (callers guard on `_mmh3`)."""
    if _mmh3 is None:  # pragma: no cover - guarded by callers
        raise RuntimeError("mmh3 is not installed")
    return _mmh3.hash(base64.encodebytes(data))


# ── feeder (a): cert-SAN + crt.sh ?O= org pivot ───────────────────────────────
async def _crtsh_by_org(client, org: str) -> set[str]:
    """Apexes whose crt.sh certificate subject O= (OV/EV Organization) matches `org`.
    A free reverse-by-organisation pivot. Never raises."""
    apexes: set[str] = set()
    try:
        r = await client.get(
            "https://crt.sh/?O=" + quote(org) + "&output=json",
            timeout=passive._CT_TIMEOUT, headers={"Accept": "application/json"},
        )
        if getattr(r, "status_code", 200) != 200:
            return apexes
        entries = r.json()
    except Exception:
        return apexes
    for e in entries or []:
        for n in (e.get("name_value", "") or "").split("\n"):
            apex = _apex_of(n)
            if apex:
                apexes.add(apex)
    return apexes


async def _feed_cert_san(identity: CompanyIdentity, seeds, *, client, crtsh, certspotter,
                         exclude: set[str], max_per_feeder: int) -> set[tuple[str, str, str]]:
    """SANs sharing a seed's cert (crt.sh, certspotter fallback) + a crt.sh ?O=<org> pivot.
    Wildcard certs can dump hundreds of apexes, so the noise denylist AND max_per_feeder cap
    both apply."""
    out: set[tuple[str, str, str]] = set()

    def _keep(apex: str) -> bool:
        return bool(apex) and apex not in exclude \
            and apex not in attribution_cluster._CERT_NOISE_APEXES

    for seed in seeds:
        status, names, _ = await crtsh(client, seed)
        if status != "ok":
            status, names, _ = await certspotter(client, seed)
            if status != "ok":
                names = set()
        for name in names:
            apex = _apex_of(name)
            if _keep(apex):
                out.add((apex, f"shares a cert with {seed}", "crt.sh"))
                if len(out) >= max_per_feeder:
                    return out

    # Org-subject pivot — guarded against generic short names (per the skill's guardrail).
    for org in dict.fromkeys(identity.norm_names):
        if len(org) < _MIN_ORG_LEN:
            continue
        for apex in await _crtsh_by_org(client, org):
            if _keep(apex):
                out.add((apex, f"cert subject O= matches '{org}'", "crt.sh"))
                if len(out) >= max_per_feeder:
                    return out
    return out


# ── feeder (c): same private nameserver ───────────────────────────────────────
async def _feed_same_ns(identity: CompanyIdentity, seeds, *, client, doh,
                        exclude: set[str]) -> set[tuple[str, str, str]]:
    """A seed's PRIVATE (non-managed) nameserver apex is itself an org-owned domain."""
    out: set[tuple[str, str, str]] = set()
    for seed in seeds:
        for ns in await doh(client, seed, "NS"):
            ns = (ns or "").strip().rstrip(".").lower()
            if not ns or _is_managed_ns(ns):
                continue
            apex = registrable_domain(ns)
            if apex and apex not in exclude:
                out.add((apex, f"seed {seed} uses private NS {ns} -> {apex}", "dns"))
    return out


# ── feeder (d): ASN co-tenancy (hard-bounded PTR sweep) ───────────────────────
def _hosts_from_prefixes(prefixes, cap: int):
    """Enumerate up to `cap` host IPs across the (IPv4) prefixes. Returns None if the total
    announced address space exceeds _MAX_ASN_SPACE — an org whose ASN routes a /8 is not a
    co-tenancy signal, and PTR-sweeping it would stall the stream."""
    total = 0
    nets = []
    for p in prefixes:
        try:
            net = ipaddress.ip_network((p or "").strip(), strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        total += net.num_addresses
        if total > _MAX_ASN_SPACE:
            return None
        nets.append(net)
    hosts: list[str] = []
    for net in nets:
        for ip in net.hosts():
            hosts.append(str(ip))
            if len(hosts) >= cap:
                return hosts
    return hosts


async def _feed_asn_cotenancy(identity: CompanyIdentity, seeds, *, client, doh, asn_for_ip,
                              ptr_lookup, prefixes_fetch, exclude: set[str],
                              max_asn_ptr: int) -> set[tuple[str, str, str]]:
    """Bounded reverse-IP by PTR: a seed's ASN, if it is a genuinely org-owned (non-cloud)
    AS of bounded size, is PTR-swept for co-tenant apexes. Near-empty for cloud-hosted orgs
    (correct — that co-tenancy is noise), high-value on a private ASN."""
    out: set[tuple[str, str, str]] = set()
    for seed in seeds:
        ips = await doh(client, seed, "A")
        if not ips:
            continue
        info = await asn_for_ip(client, ips[0])
        asn = str((info or {}).get("asn") or "").strip()
        org = (info or {}).get("org") or ""
        if not asn:
            continue
        # Cloud / CDN / mass-hosting co-tenancy says nothing about ownership — skip it.
        if asn_expand._is_shared_infra(org) or attribution_cluster._is_noise_asn(asn, org):
            continue
        hosts = _hosts_from_prefixes(await prefixes_fetch(asn), max_asn_ptr)
        if not hosts:                       # None (oversized) or empty → no signal
            continue

        sem = asyncio.Semaphore(_ASN_PTR_CONC)

        async def _ptr(ip: str) -> str:
            async with sem:
                try:
                    return await ptr_lookup(client, ip)
                except Exception:
                    return ""

        for ptr in await asyncio.gather(*[_ptr(ip) for ip in hosts]):
            apex = registrable_domain(ptr) if ptr else ""
            if apex and apex not in exclude:
                out.add((apex, f"co-tenant on {org} AS{asn} (PTR {ptr})", "cymru+ptr"))
    return out


# ── feeder (b): favicon hash pivot (ACTIVE + Shodan-key gated, default OFF) ────
async def _fetch_favicon(client, seed: str, http_get) -> bytes:
    """Fetch <seed>/favicon.ico. ACTIVE — only ever reached with active_favicon=True."""
    url = f"https://{seed}/favicon.ico"
    try:
        if http_get is not None:
            return await http_get(client, url)
        r = await client.get(url, timeout=_FAVICON_TIMEOUT)
        if getattr(r, "status_code", 200) != 200:
            return b""
        return r.content
    except Exception:
        return b""


async def _shodan_favicon_hosts(client, key: str, fhash: int) -> set[str]:
    """Shodan hosts whose favicon hash matches `fhash`. Never raises."""
    hosts: set[str] = set()
    try:
        r = await client.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": key, "query": f"http.favicon.hash:{fhash}"},
            timeout=passive._TIMEOUT,
        )
        if getattr(r, "status_code", 200) != 200:
            return hosts
        data = r.json()
    except Exception:
        return hosts
    for m in (data.get("matches") or []):
        for h in (m.get("hostnames") or []):
            hosts.add(h)
    return hosts


async def _feed_favicon(seeds, *, client, http_get, shodan_key: str, active_favicon: bool,
                        exclude: set[str], max_per_feeder: int) -> set[tuple[str, str, str]]:
    """Compute each seed's Shodan-convention favicon hash (an ACTIVE fetch) and, WITH a Shodan
    key, pivot to same-favicon hosts. Without a key it only logs the hash (manual pivot) and
    yields NO candidates. Off unless the operator authorized the active fetch; a no-op if
    mmh3 is absent."""
    out: set[tuple[str, str, str]] = set()
    if not active_favicon or _mmh3 is None:
        return out
    for seed in seeds:
        data = await _fetch_favicon(client, seed, http_get)
        if not data:
            continue
        try:
            fhash = _favicon_hash(data)
        except Exception:
            continue
        if not shodan_key:
            log.info("favicon hash for %s: %s (no Shodan key — manual pivot only)", seed, fhash)
            continue
        for host in await _shodan_favicon_hosts(client, shodan_key, fhash):
            apex = _apex_of(host)
            if apex and apex not in exclude:
                out.add((apex, f"same favicon hash {fhash} as {seed} (Shodan)", "shodan"))
                if len(out) >= max_per_feeder:
                    return out
    return out


# ── orchestration ─────────────────────────────────────────────────────────────
async def discover(identity: CompanyIdentity, seeds, *, client,
                   crtsh=passive._ct_crtsh, certspotter=passive._ct_certspotter,
                   doh=passive._doh, asn_for_ip=passive._asn_for_ip,
                   ptr_lookup=passive._ptr_lookup, prefixes_fetch=asn_expand._default_prefixes,
                   http_get=None, shodan_key: str = "", active_favicon: bool = False,
                   max_per_feeder: int = 50, max_asn_ptr: int = 256) -> dict[str, list[Signal]]:
    """Run the keyless discovery feeders concurrently and return {apex: [Signal]} for every
    candidate that is NOT already the identity's own domain or a seed. Each feeder is wrapped
    so one outage yields fewer candidates, never an exception. Every Signal has weight
    W_DISCOVERY (0.0) and a real source_server — auditable provenance, never a verdict."""
    seeds = [s for s in (seeds or []) if s]
    exclude = set(identity.domains) | set(seeds)

    async def _safe(coro):
        try:
            return await coro
        except Exception as exc:                       # one feeder down → the rest still run
            log.debug("discovery feeder failed: %s", exc)
            return set()

    cert, same_ns, asn_ct, favicon = await asyncio.gather(
        _safe(_feed_cert_san(identity, seeds, client=client, crtsh=crtsh, certspotter=certspotter,
                             exclude=exclude, max_per_feeder=max_per_feeder)),
        _safe(_feed_same_ns(identity, seeds, client=client, doh=doh, exclude=exclude)),
        _safe(_feed_asn_cotenancy(identity, seeds, client=client, doh=doh, asn_for_ip=asn_for_ip,
                                  ptr_lookup=ptr_lookup, prefixes_fetch=prefixes_fetch,
                                  exclude=exclude, max_asn_ptr=max_asn_ptr)),
        _safe(_feed_favicon(seeds, client=client, http_get=http_get, shodan_key=shodan_key,
                            active_favicon=active_favicon, exclude=exclude,
                            max_per_feeder=max_per_feeder)),
    )

    found: dict[str, list[Signal]] = {}
    for source, rows in (("disco_cert_san", cert), ("disco_same_ns", same_ns),
                         ("disco_asn", asn_ct), ("disco_favicon", favicon)):
        for apex, evidence, server in rows:
            if not apex or apex in exclude:            # belt-and-suspenders exclusion
                continue
            bucket = found.setdefault(apex, [])
            if (source, evidence) not in {(s.source, s.evidence) for s in bucket}:
                bucket.append(Signal(source, evidence, W_DISCOVERY, server))
    return found
