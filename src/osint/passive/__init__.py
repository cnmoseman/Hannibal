"""Passive OSINT checks — no direct connection to target.

All data is gathered from third-party APIs (crt.sh, hackertarget) and public DNS.
These checks leave no footprint on the target.
"""
from __future__ import annotations

import asyncio
import logging
import re
import socket

from src.osint import audit_exec
from typing import AsyncIterator

import httpx

from src.osint import http_client

from ._common import (
    _IPV4_RE,
    _TIMEOUT,
    _api_key,
    _dns_call,
    _doh,
    _doh_records,
    _get_dns_executor,
    _host_of,
    _ht_get,
    _looks_like_phone,
    _resolve_ip_async,
)
from .cloud_enum import (
    _cloud_enum_keyword,
    _cloud_enum_parse,
    _s3_candidates,
    _s3_parse_buckets,
    _s3_perm,
    _s3_run_provider,
    cloud_enum_scan,
    s3scanner_scan,
)
from .ip_intel import (
    _asn_for_ip,
    _ptr_lookup,
    abuseipdb_host,
    asn_lookup,
    censys_host,
    reverse_ip,
    shodan_host,
)
# Re-exported for external callers (active_funnel.stages/shodan, active_probe,
# tests); not referenced in this module directly.
from .ip_intel import _extract_shodan_host as _extract_shodan_host
from .ip_intel import internetdb_host as internetdb_host
from .subdomain_tools import (
    amass_scan,
    dnsrecon_scan,
    dnstwist_scan,
    subfinder_scan,
    sublist3r_scan,
    theharvester,
)
# Re-exported for external callers/tests only; not referenced in this module.
from .subdomain_tools import _TH_SOURCES_CACHE as _TH_SOURCES_CACHE
from .subdomain_tools import _read_amass_db as _read_amass_db
from .subdomain_tools import _supported_th_sources as _supported_th_sources
from .web_intel import (
    _emails_from_collected,
    darkweb_search,
    github_osint,
    msftrecon,
    otx_urls,
    phone_lookup,
    wayback_urls,
)
# Re-exported for external callers/tests only; not referenced in this module.
from .web_intel import _TRUFFLEHOG_MAX_REPOS as _TRUFFLEHOG_MAX_REPOS
from .web_intel import _trufflehog_repos as _trufflehog_repos

log = logging.getLogger(__name__)


async def whois_lookup(target: str) -> dict:
    async with http_client.async_client() as client:
        raw = await _ht_get(client, f"/whois/?q={target}")
    lines = [l for l in raw.splitlines() if l.strip() and not l.startswith("%")]
    parsed: dict[str, str] = {}
    for line in lines:
        if ":" in line:
            k, _, v = line.partition(":")
            k = k.strip().lower().replace(" ", "_")
            v = v.strip()
            if k and v and k not in parsed:
                parsed[k] = v
    return {"raw": raw, "parsed": parsed}


# Record types queried for a full DNS picture (passive — DoH resolver only).
_DNS_QUERY_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "SRV"]


def _decode_caa(data: str) -> str:
    """Decode a CAA record from DoH's generic RFC3597 hex form (e.g.
    '\\# 15 00 05 69 73 73 75 65...') into 'flags tag "value"'."""
    parts = data.split()
    if not parts or parts[0] != "\\#":
        return data
    try:
        raw = bytes.fromhex("".join(parts[2:]))
        flags, taglen = raw[0], raw[1]
        tag = raw[2:2 + taglen].decode("ascii", "replace")
        value = raw[2 + taglen:].decode("ascii", "replace")
        return f'{flags} {tag} "{value}"'
    except Exception:
        return data


async def dns_records(target: str) -> dict:
    """Comprehensive DNS via DoH — A/AAAA/CNAME/MX/NS/SOA/TXT/CAA/SRV with TTLs."""
    host = _host_of(target)
    records: dict[str, list[str]] = {}
    async with httpx.AsyncClient() as client:
        results = await asyncio.gather(*[_doh_records(client, host, rt) for rt in _DNS_QUERY_TYPES])

    for rtype, answers in zip(_DNS_QUERY_TYPES, results):
        if not answers:
            continue
        vals: list[str] = []
        for a in answers:
            value = a["data"].strip().strip('"')
            if rtype == "CAA":
                value = _decode_caa(value)
            ttl = a.get("ttl")
            vals.append(f"{value}  ·  TTL {ttl}s" if ttl is not None else value)
        records[rtype] = vals

    # Socket A fallback in case DoH returned no A record.
    try:
        # AF_INET only: this is the A-record (IPv4) fallback — getaddrinfo without a family
        # also returns AF_INET6 results, which would be appended to "A" and mislabel AAAA.
        info = await _dns_call(socket.getaddrinfo, host, None, socket.AF_INET, default=[])
        ips = sorted({r[4][0] for r in (info or [])})
        existing = {v.split("  ·")[0] for v in records.get("A", [])}
        for ip in ips:
            if ip not in existing:
                records.setdefault("A", []).append(ip)
    except Exception:
        pass

    total = sum(len(v) for v in records.values())
    return {"records": records, "host": host, "total": total}


async def subdomains(target: str) -> dict:
    async with http_client.async_client() as client:
        raw = await _ht_get(client, f"/hostsearch/?q={target}")
    subs: list[dict] = []
    for line in raw.splitlines():
        if "," in line:
            host, _, ip = line.partition(",")
            subs.append({"host": host.strip(), "ip": ip.strip()})
        elif line.strip() and not line.startswith("["):
            subs.append({"host": line.strip(), "ip": ""})
    return {"subdomains": subs, "count": len(subs)}


_CT_TIMEOUT = httpx.Timeout(25.0)   # CT sources (crt.sh especially) are slow


async def _ct_crtsh(client: httpx.AsyncClient, domain: str) -> tuple[str, set[str], list[dict]]:
    """crt.sh JSON. Returns (status, SAN names, cert detail)."""
    try:
        r = await client.get(
            f"https://crt.sh/json?q=%.{domain}&deduplicate=Y",
            timeout=_CT_TIMEOUT, headers={"Accept": "application/json"},
        )
    except Exception as exc:
        return (f"error: {str(exc)[:60]}", set(), [])
    if r.status_code != 200:
        return (f"HTTP {r.status_code}", set(), [])
    try:
        entries = r.json()
    except Exception:
        return ("bad response", set(), [])
    names: set[str] = set()
    certs: list[dict] = []
    for e in entries:
        for n in (e.get("name_value", "") or "").split("\n"):
            n = n.strip()
            if n:
                names.add(n)
        if len(certs) < 200:
            certs.append({
                "name": e.get("common_name") or (e.get("name_value", "") or "").split("\n")[0],
                "issuer": (e.get("issuer_name", "") or "").split("CN=")[-1].strip(),
                "not_before": e.get("not_before", ""),
            })
    return ("ok", names, certs)


async def _ct_certspotter(client: httpx.AsyncClient, domain: str) -> tuple[str, set[str], list[dict]]:
    """SSLMate Certspotter issuances. Keyless by default; uses an optional
    CERTSPOTTER_API_KEY (creds file or env) for higher limits if present."""
    key = _api_key("certspotter_api_key", "CERTSPOTTER_API_KEY")
    headers = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    try:
        r = await client.get(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true",
                    "expand": ["dns_names", "issuer"]},
            headers=headers, timeout=_CT_TIMEOUT,
        )
    except Exception as exc:
        return (f"error: {str(exc)[:60]}", set(), [])
    if r.status_code == 429:
        return ("rate-limited", set(), [])
    if r.status_code != 200:
        return (f"HTTP {r.status_code}", set(), [])
    try:
        data = r.json()
    except Exception:
        return ("bad response", set(), [])
    names: set[str] = set()
    certs: list[dict] = []
    for item in data:
        for n in item.get("dns_names", []) or []:
            n = n.strip()
            if n:
                names.add(n)
        if len(certs) < 200:
            iss = (item.get("issuer") or {}).get("name", "") or ""
            certs.append({
                "name": (item.get("dns_names") or [""])[0],
                "issuer": iss.split("CN=")[-1].strip() if iss else "",
                "not_before": item.get("not_before", ""),
            })
    return ("ok", names, certs)


async def cert_transparency(target: str) -> dict:
    """Pull CT-log data from crt.sh AND Certspotter concurrently, merge + dedupe
    into a clean subdomain list. Per-source status is reported so an outage shows
    as 'unavailable' rather than a misleading empty result."""
    domain = target.lstrip("*").lstrip(".").lower()

    async with http_client.async_client() as client:
        results = await asyncio.gather(
            _ct_crtsh(client, domain), _ct_certspotter(client, domain),
        )

    sources: dict[str, str] = {}
    all_names: set[str] = set()
    certs: list[dict] = []
    issuers: dict[str, int] = {}
    for name, (status, src_names, src_certs) in zip(("crt.sh", "certspotter"), results):
        sources[name] = status
        all_names |= src_names
        for c in src_certs:
            certs.append(c)
            if c.get("issuer"):
                issuers[c["issuer"]] = issuers.get(c["issuer"], 0) + 1

    # Concrete subdomains under the target; wildcards kept separate.
    subs: set[str] = set()
    wildcards: set[str] = set()
    for n in all_names:
        n = n.strip().lower().rstrip(".")
        if not n:
            continue
        if n.startswith("*."):
            wildcards.add(n)
        elif n == domain or n.endswith("." + domain):
            subs.add(n)

    sub_list = sorted(subs)
    top_issuers = sorted(issuers.items(), key=lambda kv: -kv[1])[:6]
    return {
        "subdomains": sub_list,            # full deduped set (used in the report)
        "unique_names": sub_list[:80],     # display cap for the panel
        "total": len(sub_list),
        "wildcards": sorted(wildcards)[:20],
        "issuers": [{"ca": k, "count": v} for k, v in top_issuers],
        "sources": sources,
        "certificates": certs[:60],
    }


# Common DKIM selectors to probe (no zone-walk possible, so we guess the usual ones).
_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "dkim",
    "mail", "s1", "s2", "smtp", "mandrill", "mailjet", "zoho", "fm1",
]


async def mail_auth(target: str) -> dict:
    """Assess a domain's email-spoofing posture: MX, SPF, DMARC policy, and any
    DKIM selectors that resolve. Flags weak/missing policies. Passive DNS only."""
    domain = _host_of(target)
    async with httpx.AsyncClient() as client:
        mx = await _doh(client, domain, "MX")
        root_txt = await _doh(client, domain, "TXT")
        dmarc_txt = await _doh(client, f"_dmarc.{domain}", "TXT")
        dkim: list[dict] = []
        for sel in _DKIM_SELECTORS:
            recs = await _doh(client, f"{sel}._domainkey.{domain}", "TXT")
            joined = "".join(recs)
            if "v=dkim1" in joined.lower() or "p=" in joined:
                dkim.append({"selector": sel, "record": joined[:160]})

    spf = next((t for t in root_txt if t.lower().startswith("v=spf1")), "")
    dmarc = next((t for t in dmarc_txt if t.lower().startswith("v=dmarc1")), "")
    dmarc_policy = ""
    if dmarc:
        m = re.search(r"\bp\s*=\s*(\w+)", dmarc, re.I)
        dmarc_policy = m.group(1).lower() if m else ""

    issues: list[str] = []
    if not mx:
        issues.append("No MX records (domain may not receive mail)")
    if not spf:
        issues.append("No SPF record — sender spoofing not restricted")
    elif "+all" in spf.lower():
        issues.append("SPF ends in +all — permits any sender (spoofable)")
    elif not re.search(r"[-~]all\b", spf.lower()):
        issues.append("SPF has no -all/~all fail policy")
    if not dmarc:
        issues.append("No DMARC record — no spoofing enforcement/reporting")
    elif dmarc_policy in ("none", ""):
        issues.append("DMARC p=none — monitoring only, spoofing not blocked")
    if not dkim:
        issues.append("No DKIM selector resolved (common selectors probed)")

    # Spoofability verdict (spoofcheck-style): a domain is trivially spoofable when SPF
    # doesn't hard/soft-fail unknown senders AND DMARC doesn't enforce (missing or p=none).
    spf_weak = (not spf) or ("+all" in spf.lower()) or (not re.search(r"[-~]all\b", spf.lower()))
    dmarc_weak = (not dmarc) or (dmarc_policy in ("none", ""))
    spoofable = spf_weak and dmarc_weak
    spoof_reason = ""
    if spoofable:
        spoof_reason = ("SPF does not restrict senders" if spf_weak else "") + \
                       ((" and " if spf_weak and dmarc_weak else "") +
                        ("DMARC does not enforce (missing or p=none)" if dmarc_weak else ""))

    return {
        "domain": domain, "mx": mx, "spf": spf,
        "dmarc": dmarc, "dmarc_policy": dmarc_policy,
        "dkim": dkim, "issues": issues,
        "spoofable": spoofable, "spoof_reason": spoof_reason,
    }



async def _build_dns_graph(target: str, collected: dict) -> dict:
    """dnsdumpster-style DNS graph: resolve every host (subdomains, NS, MX) to its
    IPs and annotate each unique IP with PTR + ASN/org. Passive (DoH + Team Cymru)."""
    apex = _host_of(target)

    def _clean(v: str) -> str:
        return str(v).split("  ·")[0].strip().rstrip(".").lower()

    nodes: dict[str, dict] = {}

    def add(host, kind, ip=None):
        host = str(host or "").strip().lower().rstrip(".")
        if not host or host.startswith("*."):
            return
        n = nodes.setdefault(host, {"kind": kind, "ips": set()})
        if kind in ("apex", "ns", "mx"):   # stronger kinds win over plain "sub"
            n["kind"] = kind
        if ip and _IPV4_RE.match(str(ip)):
            n["ips"].add(str(ip))

    add(apex, "apex")
    for s in ((collected.get("subdomains") or {}).get("subdomains") or []):
        if isinstance(s, dict):
            add(s.get("host", ""), "sub", s.get("ip"))
    ct = collected.get("cert_transparency") or {}
    for s in (ct.get("subdomains") or ct.get("unique_names") or []):
        add(s, "sub")
    for hh in ((collected.get("theharvester") or {}).get("hosts") or []):
        if isinstance(hh, dict):
            add(hh.get("host", ""), "sub", hh.get("ip"))
    for hh in ((collected.get("subfinder") or {}).get("subdomains") or []):
        if isinstance(hh, dict):
            add(hh.get("host", ""), "sub", hh.get("ip"))
    dnsrec = (collected.get("dns") or {}).get("records") or {}
    for v in (dnsrec.get("NS") or []):
        add(_clean(v), "ns")
    for v in (dnsrec.get("MX") or []):
        toks = _clean(v).split()
        add(toks[-1] if toks else "", "mx")
    for v in (dnsrec.get("A") or []):
        add(apex, "apex", _clean(v))

    # Resolve hosts to IPs (DoH). dnsdumpster maps are IP-centric, so we keep every
    # host that resolves and DROP subdomains that don't — cert-transparency / reverse
    # PTR noise (e.g. 10-21-254-64.c3.example.com) floods the map otherwise. Resolve
    # apex/NS/MX + subs that already carry an IP first, then a budget of the rest.
    order = {"apex": 0, "ns": 1, "mx": 2, "sub": 3}
    ranked = sorted(nodes.items(), key=lambda kv: (order[kv[1]["kind"]], not kv[1]["ips"], kv[0]))
    to_resolve = dict(ranked[:120])

    sem = asyncio.Semaphore(8)
    async with httpx.AsyncClient() as client:
        async def resolve(host, n):
            if n["ips"]:
                return
            async with sem:
                for ipv in await _doh(client, host, "A"):
                    if _IPV4_RE.match(ipv):
                        n["ips"].add(ipv)
        await asyncio.gather(*[resolve(h, n) for h, n in to_resolve.items()])

        # Keep apex/NS/MX always (structural); keep a subdomain only if it resolved.
        kept = {h: n for h, n in nodes.items() if n["kind"] != "sub" or n["ips"]}
        struct = {h: n for h, n in kept.items() if n["kind"] != "sub"}
        subs = dict(sorted(((h, n) for h, n in kept.items() if n["kind"] == "sub"),
                           key=lambda kv: kv[0])[:60])
        nodes = {**struct, **subs}

        all_ips = sorted({ip for n in nodes.values() for ip in n["ips"]})[:60]

        async def enrich(ip):
            async with sem:
                ptr, asn = await asyncio.gather(_ptr_lookup(client, ip), _asn_for_ip(client, ip))
            return ip, {"ptr": ptr, **(asn or {})}
        ip_info = dict(await asyncio.gather(*[enrich(ip) for ip in all_ips]))

    out_nodes = [{"host": h, "kind": n["kind"], "ips": sorted(n["ips"])} for h, n in nodes.items()]
    return {"apex": apex, "nodes": out_nodes, "ips": ip_info}


async def zone_transfer(target: str) -> dict:
    """Attempt a DNS zone transfer (AXFR) against each nameserver. A successful
    transfer is a serious misconfiguration that dumps the entire zone."""
    domain = _host_of(target)
    async with httpx.AsyncClient() as client:
        ns_list = [n.rstrip(".").lower() for n in await _doh(client, domain, "NS")][:8]
    if not ns_list:
        return {"nameservers": [], "transfers": [], "vulnerable": False}

    vulnerable = False
    sem = asyncio.Semaphore(4)

    async def try_axfr(ns: str) -> dict:
        nonlocal vulnerable
        try:
            async with sem:
                out = await audit_exec.run_with_timeout(
                    "dig", "AXFR", f"@{ns}", domain, "+noall", "+answer", "+time=6", "+tries=1",
                    timeout=12,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                )
        except Exception:
            return {"ns": ns, "ok": False, "records": 0, "hosts": []}
        lines = [ln for ln in out.decode("utf-8", "replace").splitlines() if ln.strip() and not ln.startswith(";")]
        ok = len(lines) > 1  # more than the lone SOA = a real transfer
        if ok:
            vulnerable = True
        hosts = sorted({ln.split()[0].rstrip(".") for ln in lines if ln.split()})[:40]
        return {"ns": ns, "ok": ok, "records": len(lines), "hosts": hosts}

    transfers = list(await asyncio.gather(*[try_axfr(ns) for ns in ns_list]))
    return {"nameservers": ns_list, "transfers": transfers, "vulnerable": vulnerable}


def _rdap_vcard(entity: dict) -> dict:
    """Pull name/org/email out of an RDAP entity's jCard (vcardArray)."""
    out = {"name": "", "org": "", "email": ""}
    arr = entity.get("vcardArray")
    if not (isinstance(arr, list) and len(arr) > 1 and isinstance(arr[1], list)):
        return out
    for prop in arr[1]:
        if not (isinstance(prop, list) and len(prop) >= 4):
            continue
        key, val = str(prop[0]).lower(), prop[3]
        if isinstance(val, list):
            val = " ".join(str(v) for v in val if v)
        val = str(val).strip()
        if not val:
            continue
        if key == "fn" and not out["name"]:
            out["name"] = val
        elif key == "org" and not out["org"]:
            out["org"] = val
        elif key == "email" and not out["email"]:
            out["email"] = val
    return out


async def rdap_lookup(target: str) -> dict:
    """Domain registration data via RDAP — the structured successor to WHOIS.

    Keyless and passive: queries rdap.org, which redirects to the authoritative
    registry/registrar RDAP server. Surfaces the registrant (owner) email/org when
    the registry exposes it — this survives GDPR redaction better than text WHOIS —
    plus registrar, key dates, nameservers, and every contact email found. This is
    the primary domain↔registered-email link (mirrors leebaird/discover's RDAP path)."""
    domain = _host_of(target)
    try:
        async with http_client.async_client(follow_redirects=True, timeout=_TIMEOUT) as client:
            r = await client.get(
                f"https://rdap.org/domain/{domain}",
                headers={"Accept": "application/rdap+json"},
            )
        # The authoritative server that actually answered (rdap.org 302-redirects to the
        # registry/registrar RDAP) — provenance for anything sourced from this record.
        source_server = r.url.host or "rdap.org"
        if r.status_code == 404:
            return {"domain": domain, "found": False, "source_server": source_server,
                    "note": "no RDAP record (TLD may not support RDAP)"}
        if r.status_code != 200:
            return {"domain": domain, "error": f"RDAP HTTP {r.status_code}",
                    "source_server": source_server}
        data = r.json()
    except Exception as exc:
        return {"domain": domain, "error": str(exc)[:120]}

    by_role: dict[str, dict] = {}
    all_emails: set[str] = set()
    registrar = ""
    for e in (data.get("entities") or []):
        roles = [str(x).lower() for x in (e.get("roles") or [])]
        vc = _rdap_vcard(e)
        if vc["email"]:
            all_emails.add(vc["email"].lower())
        if "registrar" in roles and (vc["org"] or vc["name"]):
            registrar = vc["org"] or vc["name"]
        for role in roles:
            by_role.setdefault(role, vc)
        # Nested entities (e.g. registrar → abuse contact) carry more emails.
        for sub in (e.get("entities") or []):
            svc = _rdap_vcard(sub)
            if svc["email"]:
                all_emails.add(svc["email"].lower())

    registrant = (by_role.get("registrant") or by_role.get("administrative")
                  or by_role.get("technical") or {})
    events: dict[str, str] = {}
    for ev in (data.get("events") or []):
        act = str(ev.get("eventAction", "")).lower()
        if act:
            events[act] = str(ev.get("eventDate", ""))
    nameservers = [str(ns.get("ldhName", "")).lower()
                   for ns in (data.get("nameservers") or []) if ns.get("ldhName")]
    statuses = [str(s) for s in (data.get("status") or [])]

    # Per-role contacts kept separate (registrant vs admin vs technical) — attribution
    # cross-references each role's org/email independently; the merged `registrant` above
    # stays for existing callers.
    contacts = {role: {k: v for k, v in by_role[role].items() if v}
                for role in ("registrant", "administrative", "technical") if role in by_role}
    return {
        "domain": domain, "found": True,
        "registrant": {k: v for k, v in registrant.items() if v},
        "contacts": contacts,
        "registrar": registrar,
        "emails": sorted(all_emails),
        "events": events,
        "nameservers": nameservers[:20],
        "statuses": statuses,
        "source": "rdap.org",
        "source_server": source_server,
    }


async def reverse_whois(term: str, key: str) -> dict:
    """Domains sharing a registrant (email / org / name) via the WhoisXML Reverse
    WHOIS API. Key-gated (whoisxml_api_key) and consumes WhoisXML credits.

    The OSINT pivot leebaird/discover can't do automatically: a registrant term
    (usually the RDAP registrant email) → every other domain registered with it =
    the organisation's broader domain footprint."""
    if not term:
        return {"configured": True, "term": "", "domains": [], "count": 0}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(30.0)) as client:
            r = await client.post(
                "https://reverse-whois.whoisxmlapi.com/api/v2",
                json={
                    "apiKey": key,
                    "searchType": "current",
                    "mode": "purchase",
                    "punycode": True,
                    "basicSearchTerms": {"include": [term]},
                },
            )
        if r.status_code in (401, 403):
            return {"configured": True, "term": term, "error": "invalid WhoisXML API key",
                    "domains": [], "count": 0}
        if r.status_code != 200:
            return {"configured": True, "term": term, "error": f"WhoisXML HTTP {r.status_code}",
                    "domains": [], "count": 0}
        data = r.json()
    except Exception as exc:
        return {"configured": True, "term": term, "error": str(exc)[:120], "domains": [], "count": 0}

    domains: set[str] = set()
    for d in (data.get("domainsList") or []):
        if isinstance(d, dict):
            name = str(d.get("domainName") or d.get("name") or "").strip().lower()
        else:
            name = str(d).strip().lower()
        if name:
            domains.add(name)
    return {"configured": True, "term": term,
            "domains": sorted(domains)[:1000],
            "count": int(data.get("domainsCount") or len(domains))}


async def run_passive(target: str, darkweb: bool = False,
                      th_sources: list[str] | None = None,
                      ai_recon_enabled: bool = True,
                      use_serpapi: bool = True,
                      company_name: str = "",
                      amass_enabled: bool = False) -> AsyncIterator[dict]:
    """Yield finding dicts as each passive check completes.

    `darkweb` opts into the Ahmia dark-web mentions search (off by default).
    `th_sources` selects which theHarvester `-b` sources run (None = default set).
    `ai_recon_enabled` toggles the LLM-driven web-search recon (on by default).
    `use_serpapi` controls whether SerpAPI is used (True) or forced to DDG (False).
    `company_name` (optional) drives AI-Recon's people/org searches; blank = derived
    from the domain.
    `amass_enabled` opts into the amass subdomain enum (off by default — it is thorough
    but slow and can hang / spike memory; the other subdomain sources still run).

    Breach correlation is NOT run here — it's a separate, user-driven step after the
    scan (pick which discovered emails to query + match mode); see /api/osint/breach-check."""
    from src.config import get_config

    # Phone-number target → run ONLY the phone lookup. Every domain/IP check below
    # would just hammer the phone string and return errors/garbage. (IPs can look
    # phone-shaped — e.g. 192.168.100.200 is 12 digits — so exclude real IPv4.)
    if _looks_like_phone(target) and not _IPV4_RE.match(_host_of(target)):
        cfg = get_config().osint
        if not _api_key("numverify_api_key", cfg.numverify_api_key_env):
            yield {"check": "phone", "status": "error",
                   "data": {"error": "Numverify API key not configured — add it under Tools → APIs → Phone"}}
            return
        try:
            yield {"check": "phone", "status": "ok", "data": await phone_lookup(target)}
        except Exception as exc:
            yield {"check": "phone", "status": "error", "data": {"error": str(exc)}}
        return

    checks = [
        ("whois", whois_lookup(target)),
        ("dns", dns_records(target)),
        ("subdomains", subdomains(target)),
        ("cert_transparency", cert_transparency(target)),
        ("asn", asn_lookup(target)),
        ("wayback", wayback_urls(target)),
        ("mail_auth", mail_auth(target)),
    ]

    # Domain-only checks (skip for bare IPs).
    if not _IPV4_RE.match(_host_of(target)):
        checks.append(("theharvester", theharvester(target, sources=th_sources)))
        checks.append(("subfinder", subfinder_scan(target)))
        # amass is thorough but slow (and can hang / spike memory) — opt-in only.
        if amass_enabled:
            checks.append(("amass", amass_scan(target)))
        checks.append(("sublist3r", sublist3r_scan(target)))
        checks.append(("dnsrecon", dnsrecon_scan(target)))
        checks.append(("dnstwist", dnstwist_scan(target)))
        checks.append(("s3scanner", s3scanner_scan(target)))
        checks.append(("cloud_enum", cloud_enum_scan(target)))
        checks.append(("zone_transfer", zone_transfer(target)))
        checks.append(("rdap", rdap_lookup(target)))
        checks.append(("github", github_osint(target, company_name)))
        checks.append(("msft", msftrecon(target)))
        checks.append(("otx_urls", otx_urls(target)))

    # Resolve the target to an IPv4 ONCE here and thread it into every check that
    # needs it (people/ARIN, reverse_ip, and the keyed IP-enrichment services).
    # Previously each of those resolved the same target independently (~5× per
    # run); _resolve_ip normalizes scheme/port via _host_of, returns "" on failure
    # and never raises. ip == target means the target was already a bare IP.
    ip = await _resolve_ip_async(target)

    # People / org OSINT (SEC EDGAR + ARIN POCs) — keyless, passive. Useful for
    # both domains and bare IPs (ARIN keys off the resolved IP).
    from src.osint.people import people_osint
    checks.append(("people", people_osint(target, ip=ip)))

    # Reverse IP — only when the target resolved to a DIFFERENT address (a bare-IP
    # target has nothing to reverse against itself).
    if ip and ip != target:
        checks.append(("reverse_ip", reverse_ip(ip)))

    # Key-gated enrichment — only schedule when configured, so unconfigured
    # services never appear in the findings stream.
    from src.config import get_config
    cfg = get_config().osint
    if _api_key("shodan_api_key", cfg.shodan_api_key_env):
        checks.append(("shodan", shodan_host(target, ip=ip)))
    if _api_key("censys_api_id", cfg.censys_api_id_env) and _api_key("censys_api_secret", cfg.censys_api_secret_env):
        checks.append(("censys", censys_host(target, ip=ip)))
    # app-native "Other" scan checks: run when keyed AND selected in the picker
    # (th_sources None = default/unfiltered = run, so nothing regresses).
    def _other_on(sid: str) -> bool:
        return th_sources is None or sid in th_sources
    if _api_key("abuseipdb_api_key", cfg.abuseipdb_api_key_env) and _other_on("abuseipdb"):
        checks.append(("abuseipdb", abuseipdb_host(target, ip=ip)))
    if _looks_like_phone(target) and _api_key("numverify_api_key", cfg.numverify_api_key_env) and _other_on("numverify"):
        checks.append(("phone", phone_lookup(target)))

    # Dark-web mentions — opt-in only (illicit-content caveat); see darkweb_search.
    if darkweb:
        checks.append(("darkweb", darkweb_search(target)))

    # AI-Recon — LLM-driven web search for subdomains, leaked creds, people intel.
    if ai_recon_enabled and not _IPV4_RE.match(_host_of(target)):
        from src.osint.ai_recon import ai_recon as _ai_recon
        checks.append(("ai_recon", _ai_recon(_host_of(target), use_serpapi=use_serpapi,
                                              company_name=company_name)))

    tasks = {name: asyncio.create_task(coro) for name, coro in checks}

    collected: dict[str, dict] = {}
    for name, task in tasks.items():
        try:
            result = await task
            collected[name] = result
            yield {"check": name, "status": "ok", "data": result}
        except Exception as exc:
            yield {"check": name, "status": "error", "data": {"error": str(exc)}}

    # DNS graph enrichment (dnsdumpster-style) — resolve every host to its IPs and
    # annotate each IP with PTR + ASN/org. Runs last, once hosts are discovered.
    if not _IPV4_RE.match(_host_of(target)):
        try:
            graph = await _build_dns_graph(target, collected)
            if graph.get("nodes"):
                yield {"check": "dns_graph", "status": "ok", "data": graph}
        except Exception as exc:
            log.warning("dns_graph enrichment failed: %s", exc)

        # Reverse-WHOIS pivot — key-gated (WhoisXML). Runs after RDAP so it can key
        # off the discovered registrant email/org → the org's wider domain footprint.
        # Consumes WhoisXML credits, so it only fires when a key is configured AND
        # RDAP surfaced a registrant term to pivot on.
        wx_key = _api_key("whoisxml_api_key", "WHOISXML_API_KEY")
        if wx_key:
            reg = (collected.get("rdap") or {}).get("registrant") or {}
            term = reg.get("email") or reg.get("org") or ""
            if term:
                try:
                    rw = await reverse_whois(term, wx_key)
                    if rw.get("domains") or rw.get("error"):
                        yield {"check": "reverse_whois", "status": "ok", "data": rw}
                except Exception as exc:
                    log.warning("reverse_whois enrichment failed: %s", exc)

        # Employee enumeration (CrossLinked-style) — scrape LinkedIn profile titles
        # via Bing + Hunter.io (key-gated), permuting candidate emails from the format
        # the harvested emails reveal. Runs last so it sees the SEC-matched company
        # name and every harvested email. Emitted as a "people" finding → merges into
        # the People/Org section.
        try:
            from src.osint.people import linkedin_people, hunter_people, _company_guess
            host = _host_of(target)
            ppl_prior = collected.get("people") or {}
            company = (ppl_prior.get("company") or _company_guess(target)).strip()
            harvested = _emails_from_collected(collected)
            li, hu = await asyncio.gather(
                # verify_emails=True runs the keyless MX check (passive DNS) so permuted
                # candidate emails get upgraded to 'verified' where the domain has MX; the
                # active SMTP RCPT probe stays off (smtp_probe defaults False).
                linkedin_people(company, host, harvested, verify_emails=True),
                hunter_people(host),
            )
            merged = (li.get("people") or []) + (hu.get("people") or [])
            if merged:
                yield {"check": "people", "status": "ok", "data": {
                    "people": merged, "count": len(merged), "company": company,
                    "email_format": li.get("email_format"),
                    "sources": {"linkedin": li.get("count", 0),
                                "hunter": hu.get("count", 0) if hu.get("configured") else "no key"},
                }}
        except Exception as exc:
            log.warning("employee enumeration failed: %s", exc)
