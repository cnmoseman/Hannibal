"""DNS, certificate-transparency and mail-posture intel (passive).

WHOIS, full DNS record sweep (DoH), HackerTarget subdomain hostsearch,
certificate-transparency enumeration (crt.sh + certspotter), SPF/DKIM/DMARC
mail-auth posture, the dnsdumpster-style DNS graph, and zone-transfer checks.
All passive: data comes from public DNS (over DoH) and third-party APIs, never
from contact with the target.
"""
from __future__ import annotations

import asyncio
import re
import socket

import httpx

from src.osint import audit_exec, http_client

from ._common import (
    _IPV4_RE,
    _api_key,
    _dns_call,
    _doh,
    _doh_records,
    _host_of,
    _ht_get,
)
from .ip_intel import _asn_for_ip, _ptr_lookup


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
        audit_exec.count_call("crt.sh")   # passive API budget (recon run caps)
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
        audit_exec.count_call("certspotter")   # passive API budget (recon run caps)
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


