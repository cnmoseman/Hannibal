"""Passive OSINT checks — no direct connection to target.

All data is gathered from third-party APIs (crt.sh, hackertarget) and public DNS.
These checks leave no footprint on the target.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import tempfile
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from src.osint import audit_exec
from typing import AsyncIterator

import httpx

from src.osint import http_client

log = logging.getLogger(__name__)

_HACKERTARGET = "https://api.hackertarget.com"
_TIMEOUT = httpx.Timeout(15.0)

# Blocking DNS resolution (getaddrinfo / gethostbyname) can stall for the OS
# resolver's own timeout — often tens of seconds — and does NOT honor
# socket.setdefaulttimeout(): name resolution is a C-library call Python can't
# interrupt. We run every such call on a small DEDICATED thread pool, isolated
# from asyncio's shared default (to_thread) executor so a burst of slow lookups
# can't starve unrelated to_thread work, and bound each call with asyncio.wait_for
# so callers get a timely fallback instead of blocking. A thread left stuck in
# getaddrinfo drains on its own once the OS call returns; the pool bound caps how
# many can be stuck at once.
#
# The timeout is deliberately generous (10s): run_passive resolves a target ONCE
# and threads the IP into every IP-keyed check, so a too-tight cap would turn one
# slow-but-reachable lookup into "could not resolve" across people/ARIN + shodan +
# censys + abuseipdb for the whole run. A lookup that still fails within 10s is a
# genuine failure — those checks need an IP and would report the same "could not
# resolve" individually anyway, just 4–5× over. Resolve-once also lowers pool
# pressure (1 lookup/run instead of ~5), so saturation is less likely than before.
_DNS_WORKERS = max(1, int(os.getenv("HANNIBAL_DNS_WORKERS", "16") or 16))
_DNS_TIMEOUT = max(1.0, float(os.getenv("HANNIBAL_DNS_TIMEOUT", "10") or 10))
_dns_executor: ThreadPoolExecutor | None = None


def _get_dns_executor() -> ThreadPoolExecutor:
    """Lazily create the dedicated DNS pool on first use (so merely importing this
    module for a helper allocates nothing). ThreadPoolExecutor spawns workers
    on-demand and self-registers an atexit join, so no explicit shutdown is
    needed."""
    global _dns_executor
    if _dns_executor is None:
        _dns_executor = ThreadPoolExecutor(max_workers=_DNS_WORKERS, thread_name_prefix="hb-dns")
    return _dns_executor


async def _dns_call(func, *args, default=None, timeout: float | None = None):
    """Run a blocking DNS call on the dedicated pool, bounded by _DNS_TIMEOUT.

    Returns ``default`` on timeout or any resolver error. On timeout the worker
    thread keeps running until the OS call returns (it cannot be interrupted) but
    is isolated to this pool, so it can't starve the general to_thread executor."""
    loop = asyncio.get_running_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(_get_dns_executor(), func, *args),
            timeout=timeout if timeout is not None else _DNS_TIMEOUT,
        )
    except Exception:   # includes asyncio.TimeoutError and socket.gaierror
        return default

# DNS-over-HTTPS resolver (Cloudflare). Lets us read TXT/MX/etc. without a DNS
# library and without touching the target — the query goes to the resolver only.
_DOH = "https://cloudflare-dns.com/dns-query"
# RR type → DoH numeric type, used to filter the resolver's Answer section.
_RR_TYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
            "AAAA": 28, "SRV": 33, "DNAME": 39, "CAA": 257}


def _host_of(target: str) -> str:
    """Reduce a URL/host/target to a bare hostname."""
    return target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()


async def _doh(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
    """Resolve a record via DoH, returning the data strings for that type only."""
    try:
        r = await client.get(
            _DOH,
            params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"},
            timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            return []
        want = _RR_TYPE.get(rtype)
        out: list[str] = []
        for ans in r.json().get("Answer", []) or []:
            if want is not None and ans.get("type") != want:
                continue
            out.append(str(ans.get("data", "")).strip().strip('"'))
        return out
    except Exception:
        return []


async def _doh_records(client: httpx.AsyncClient, name: str, rtype: str) -> list[dict]:
    """Like _doh but keeps the TTL per record (for detailed DNS output)."""
    try:
        r = await client.get(
            _DOH, params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"}, timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            return []
        want = _RR_TYPE.get(rtype)
        out: list[dict] = []
        for ans in r.json().get("Answer", []) or []:
            if want is not None and ans.get("type") != want:
                continue
            out.append({"data": str(ans.get("data", "")).strip(), "ttl": ans.get("TTL")})
        return out
    except Exception:
        return []


async def _ht_get(client: httpx.AsyncClient, path: str) -> str:
    """Hit a HackerTarget API endpoint, return raw text."""
    try:
        r = await client.get(f"{_HACKERTARGET}{path}", timeout=_TIMEOUT)
        text = r.text.strip()
        if "error check your" in text.lower() or "api count exceeded" in text.lower():
            return f"[rate-limited] {text}"
        return text
    except Exception as exc:
        return f"[error] {exc}"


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


async def asn_lookup(target: str) -> dict:
    async with http_client.async_client() as client:
        # Resolve to IP first if domain. _resolve_ip normalizes scheme/port (_host_of)
        # before resolving, so a URL target doesn't query the ASN service with raw input;
        # fall back to the bare host when resolution fails.
        ip = await _resolve_ip_async(target) or _host_of(target)
        raw = await _ht_get(client, f"/aslookup/?q={ip}")
    return {"raw": raw, "ip": ip}


async def reverse_ip(ip: str) -> dict:
    async with http_client.async_client() as client:
        raw = await _ht_get(client, f"/reverseiplookup/?q={ip}")
    hosts = [l.strip() for l in raw.splitlines() if l.strip() and not l.startswith("[")]
    return {"hosts": hosts, "count": len(hosts)}


# URL substrings worth flagging when found in archived history.
_WAYBACK_SENSITIVE = re.compile(
    r"(\.env|\.git|\.sql|\.bak|\.old|\.swp|backup|dump|admin|login|wp-config|phpinfo"
    r"|config\.|credentials|\.json|api[_-]?key|access[_-]?token|token=|password|secret"
    r"|/\.well-known/|swagger|graphql|\.zip|\.tar|\.gz|\.tgz|/debug|/internal)",
    re.I,
)


async def wayback_urls(target: str) -> dict:
    """Pull a domain's archived URLs from the Wayback CDX index and flag any whose
    path looks sensitive (secrets, backups, admin, debug). Passive — the request
    goes to web.archive.org, never the target."""
    domain = _host_of(target)
    try:
        async with http_client.async_client() as client:
            r = await client.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"{domain}/*",
                    "output": "json",
                    "fl": "original,timestamp,statuscode,mimetype",
                    "collapse": "urlkey",
                    "limit": "600",
                },
                timeout=httpx.Timeout(25.0),
            )
        # The CDX service frequently 503s under load; surface that rather than
        # reporting a misleading "0 archived URLs".
        if r.status_code != 200:
            return {"urls": [], "sensitive": [], "total": 0,
                    "error": f"Wayback CDX unavailable (HTTP {r.status_code})"}
        rows = r.json()
    except Exception as exc:
        log.warning("wayback error: %s", exc)
        return {"urls": [], "sensitive": [], "total": 0, "error": str(exc)[:120]}

    # First row is the column header when present; drop it.
    if rows and isinstance(rows[0], list) and rows[0][:1] == ["original"]:
        rows = rows[1:]

    seen: set[str] = set()
    urls: list[dict] = []
    sensitive: list[dict] = []
    for row in rows:
        if not row:
            continue
        orig = row[0]
        if orig in seen:
            continue
        seen.add(orig)
        item = {"url": orig, "timestamp": row[1] if len(row) > 1 else ""}
        urls.append(item)
        if _WAYBACK_SENSITIVE.search(orig):
            sensitive.append(item)
    return {"urls": urls[:300], "sensitive": sensitive[:80], "total": len(seen)}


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


# ── Key-gated third-party enrichment (Shodan / Censys / Numverify) ────────────
# These query an external API about the target's IP/number — they never touch the
# target itself, so they stay in the passive set. Each is only scheduled when its
# key is configured (see run_passive), so unconfigured services produce no noise.


def _api_key(cred_key: str, env_name: str) -> str:
    """Resolve an API key: stored credentials file first, then environment."""
    from src.osint.breach import _load_creds
    creds = _load_creds()
    return (creds.get(cred_key) or os.environ.get(env_name, "") or "").strip()


def _resolve_ip(target: str) -> str:
    """Return the target's IPv4 if it is/resolves to one, else ''."""
    host = _host_of(target)
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return host
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


async def _resolve_ip_async(target: str, timeout: float | None = None) -> str:
    """Off-loop ``_resolve_ip`` on the dedicated, bounded DNS pool.

    Returns '' on failure or timeout (never raises). Prefer this over
    ``asyncio.to_thread(_resolve_ip, ...)`` so a slow lookup can't stall the
    shared default executor — see ``_dns_call``."""
    # _dns_call returns the "" default on timeout/error and _resolve_ip always
    # returns a str, so the result is already a plain str — no further coalescing.
    return await _dns_call(_resolve_ip, target, default="", timeout=timeout)


_PHONE_RE = re.compile(r"^\+?\d[\d\s().-]{5,}\d$")


def _looks_like_phone(target: str) -> bool:
    t = (target or "").strip()
    digits = re.sub(r"\D", "", t)
    return 7 <= len(digits) <= 15 and bool(_PHONE_RE.match(t))


def _extract_shodan_host(data: dict, ip: str) -> dict:
    """Pull the high-value signal out of a full /shodan/host response — not just ports, but
    per-service product+version+CPE, HTTP components, TLS/JARM, per-CVE CVSS, and host tags.
    Every field is guarded because Shodan's banner schema varies by service/version."""
    services: list[dict] = []
    components: set[str] = set()
    http: dict = {}
    tls: dict = {}
    cvss: dict[str, float] = {}
    for b in (data.get("data") or [])[:30]:
        if not isinstance(b, dict):
            continue
        cpe = b.get("cpe23") or b.get("cpe") or []
        if isinstance(cpe, str):
            cpe = [cpe]
        services.append({
            "port": b.get("port"), "transport": b.get("transport", ""),
            "product": (b.get("product") or "")[:60], "version": (b.get("version") or "")[:30],
            "cpe": [c for c in cpe[:3] if c],
        })
        h = b.get("http") if isinstance(b.get("http"), dict) else {}
        if h:
            if not http:
                http = {"title": (h.get("title") or "")[:120],
                        "server": (h.get("server") or b.get("server") or "")[:80],
                        "waf": h.get("waf") or ""}
            comps = h.get("components")
            if isinstance(comps, dict):
                components.update(str(c) for c in comps)
        if not tls and (b.get("ssl") or b.get("jarm")):
            cert = (b.get("ssl") or {}).get("cert") or {}
            issuer = cert.get("issuer") if isinstance(cert.get("issuer"), dict) else {}
            tls = {"jarm": b.get("jarm") or "", "issuer": (issuer.get("CN") or "")[:60],
                   "expires": cert.get("expires") or ""}
        for cve, meta in (b.get("vulns") or {}).items():
            if isinstance(meta, dict) and meta.get("cvss") is not None:
                try:
                    cvss[cve] = float(meta["cvss"])
                except (TypeError, ValueError):
                    pass
    if components:
        http["components"] = sorted(components)
    out = {
        "configured": True, "ip": ip,
        "org": data.get("org", ""), "isp": data.get("isp", ""), "os": data.get("os"),
        "hostnames": data.get("hostnames", []) or [],
        "ports": sorted(data.get("ports", []) or []),
        "vulns": sorted(data.get("vulns", []) or []),
        "tags": sorted(data.get("tags", []) or []),
        "services": services[:20],
    }
    if http:
        out["http"] = http
    if tls:
        out["tls"] = tls
    if cvss:
        out["cvss"] = cvss
    return out


async def internetdb_host(ip: str) -> dict:
    """Shodan InternetDB — the FREE, keyless companion API: open ports, known CVEs, CPEs,
    hostnames and tags for an IP. No API key, no query credits, ~10k req/s, weekly-updated,
    no banners (https://internetdb.shodan.io/{ip}). Free for non-commercial use per Shodan's
    terms. Returns {} shape mirroring shodan_host's list fields, or {error}."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"error": "not an IP address"}
    try:
        await audit_exec.record_api_call("shodan-internetdb", f"https://internetdb.shodan.io/{ip}", target=ip)
        async with httpx.AsyncClient() as client:
            r = await client.get(f"https://internetdb.shodan.io/{ip}", timeout=_TIMEOUT)
        if r.status_code == 404:
            return {"ip": ip, "ports": [], "note": "no InternetDB data for host"}
        if r.status_code == 429:
            return {"error": "InternetDB rate-limited (429)"}
        if r.status_code != 200:
            return {"error": f"InternetDB HTTP {r.status_code}"}
        d = r.json()
    except Exception as exc:
        return {"error": str(exc)[:120]}
    return {
        "ip": d.get("ip", ip),
        "ports": sorted(d.get("ports", []) or []),
        "vulns": sorted(d.get("vulns", []) or []),
        "cpes": d.get("cpes", []) or [],
        "hostnames": d.get("hostnames", []) or [],
        "tags": d.get("tags", []) or [],
    }


async def shodan_host(target: str, ip: str | None = None) -> dict:
    """Shodan host intel: open ports, services, hostnames, known CVEs.

    ``ip`` lets a caller pass a pre-resolved IP (e.g. run_passive resolves the
    target once and threads it into every keyed check) to avoid re-resolving;
    when None the target is resolved here for standalone use."""
    from src.config import get_config
    key = _api_key("shodan_api_key", get_config().osint.shodan_api_key_env)
    if not key:
        return {"configured": False}
    if ip is None:
        ip = await _resolve_ip_async(target)
    if not ip:
        return {"configured": True, "error": "could not resolve target to an IP"}
    try:
        await audit_exec.record_api_call("shodan", f"https://api.shodan.io/shodan/host/{ip}", target=ip)
        async with httpx.AsyncClient() as client:
            for attempt in range(3):               # 1 try + 2 retries on rate-limit (~1 req/s cap)
                r = await client.get(
                    f"https://api.shodan.io/shodan/host/{ip}",
                    params={"key": key}, timeout=_TIMEOUT,
                )
                if r.status_code == 429 and attempt < 2:
                    try:
                        wait = float(r.headers.get("retry-after") or 0)
                    except (TypeError, ValueError):
                        wait = 0.0
                    await asyncio.sleep(max(wait, 1.5 * (attempt + 1)))   # honor Retry-After, else back off
                    continue
                break
        if r.status_code == 401:
            return {"configured": True, "error": "invalid Shodan API key"}
        if r.status_code == 404:
            return {"configured": True, "ip": ip, "ports": [], "note": "no Shodan data for host"}
        if r.status_code == 429:
            return {"configured": True, "error": "rate-limited (429) — try again shortly"}
        if r.status_code != 200:
            return {"configured": True, "error": f"Shodan HTTP {r.status_code}"}
        data = r.json()
    except Exception as exc:
        return {"configured": True, "error": str(exc)[:120]}
    return _extract_shodan_host(data, ip)


async def censys_host(target: str, ip: str | None = None) -> dict:
    """Censys host view: ASN, location, and observed services for the IP.

    ``ip`` lets a caller pass a pre-resolved IP to avoid re-resolving; when None
    the target is resolved here for standalone use."""
    from src.config import get_config
    cfg = get_config().osint
    api_id = _api_key("censys_api_id", cfg.censys_api_id_env)
    secret = _api_key("censys_api_secret", cfg.censys_api_secret_env)
    if not (api_id and secret):
        return {"configured": False}
    if ip is None:
        ip = await _resolve_ip_async(target)
    if not ip:
        return {"configured": True, "error": "could not resolve target to an IP"}
    try:
        await audit_exec.record_api_call("censys", f"https://search.censys.io/api/v2/hosts/{ip}", target=ip)
        async with httpx.AsyncClient() as client:
            r = await client.get(
                f"https://search.censys.io/api/v2/hosts/{ip}",
                auth=(api_id, secret),
                headers={"Accept": "application/json"},
                timeout=_TIMEOUT,
            )
        if r.status_code in (401, 403):
            return {"configured": True, "error": "invalid Censys credentials"}
        if r.status_code == 404:
            return {"configured": True, "ip": ip, "services": [], "note": "no Censys data for host"}
        if r.status_code != 200:
            return {"configured": True, "error": f"Censys HTTP {r.status_code}"}
        result = r.json().get("result", {}) or {}
    except Exception as exc:
        return {"configured": True, "error": str(exc)[:120]}
    asys = result.get("autonomous_system") or {}
    loc = result.get("location") or {}
    return {
        "configured": True, "ip": ip,
        "asn": asys.get("asn"), "as_name": asys.get("name", ""),
        "country": loc.get("country", ""),
        "services": [
            {"port": s.get("port"), "service": s.get("service_name", ""),
             "transport": s.get("transport_protocol", "")}
            for s in (result.get("services") or [])[:30]
        ],
    }


async def abuseipdb_host(target: str, ip: str | None = None) -> dict:
    """AbuseIPDB reputation: abuse-confidence score, report count, ISP, usage type.

    Mirrors the keyed-IP check shape of shodan_host/censys_host — resolves the
    target to an IPv4 and queries the v2 /check endpoint (90-day window). ``ip``
    lets a caller pass a pre-resolved IP to avoid re-resolving; when None the
    target is resolved here for standalone use."""
    from src.config import get_config
    key = _api_key("abuseipdb_api_key", get_config().osint.abuseipdb_api_key_env)
    if not key:
        return {"configured": False}
    if ip is None:
        ip = await _resolve_ip_async(target)
    if not ip:
        return {"configured": True, "error": "could not resolve target to an IP"}
    try:
        await audit_exec.record_api_call("abuseipdb", "https://api.abuseipdb.com/api/v2/check", target=ip)
        async with httpx.AsyncClient() as client:
            r = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": key, "Accept": "application/json"},
                timeout=_TIMEOUT,
            )
        if r.status_code in (401, 403):
            return {"configured": True, "error": "invalid AbuseIPDB API key"}
        if r.status_code == 429:
            return {"configured": True, "error": "AbuseIPDB rate limit exceeded"}
        if r.status_code != 200:
            return {"configured": True, "error": f"AbuseIPDB HTTP {r.status_code}"}
        data = (r.json() or {}).get("data", {}) or {}
    except Exception as exc:
        return {"configured": True, "error": str(exc)[:120]}
    return {
        "configured": True, "ip": ip,
        "abuse_score": data.get("abuseConfidenceScore", 0),
        "total_reports": data.get("totalReports", 0),
        "distinct_reporters": data.get("numDistinctUsers", 0),
        "country": data.get("countryCode", "") or "",
        "usage_type": data.get("usageType", "") or "",
        "isp": data.get("isp", "") or "",
        "domain": data.get("domain", "") or "",
        "is_whitelisted": bool(data.get("isWhitelisted")),
        "is_tor": bool(data.get("isTor")),
        "last_reported_at": data.get("lastReportedAt") or "",
    }


async def phone_lookup(target: str) -> dict:
    """Numverify phone validation: validity, country, carrier, line type."""
    from src.config import get_config
    key = _api_key("numverify_api_key", get_config().osint.numverify_api_key_env)
    if not key:
        return {"configured": False}
    number = re.sub(r"[\s().-]", "", (target or "").strip())
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                "https://apilayer.net/api/validate",
                params={"access_key": key, "number": number}, timeout=_TIMEOUT,
            )
        data = r.json() if r.status_code == 200 else {}
    except Exception as exc:
        return {"configured": True, "error": str(exc)[:120]}
    if data.get("success") is False:
        return {"configured": True, "error": (data.get("error") or {}).get("info", "numverify error")}
    return {
        "configured": True,
        "valid": data.get("valid"),
        "number": data.get("international_format") or number,
        "country": data.get("country_name", ""),
        "location": data.get("location", ""),
        "carrier": data.get("carrier", ""),
        "line_type": data.get("line_type", ""),
    }


# ── Dark-web mentions (opt-in) ────────────────────────────────────────────────
# Searches Ahmia, a CLEARNET index of .onion content. We hit ahmia.fi over normal
# HTTPS and read result titles + onion URLs only — we never fetch the onion pages
# themselves (that needs Tor and risks pulling illegal content into the app).
# Off by default; enabled per-scan via the `darkweb` flag.

_ONION_RE = re.compile(r"[a-z2-7]{16,56}\.onion", re.I)


_HIDDEN_INPUT_RE = re.compile(
    r'<input[^>]*type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']',
    re.I,
)


async def darkweb_search(target: str) -> dict:
    """Return Ahmia search hits (title + onion URL + snippet) mentioning the target.

    Ahmia's search form carries a rotating hidden anti-bot token; without it the
    server redirects /search/ back to the homepage. So we load the homepage first
    (same client, cookies preserved), lift the hidden field(s), and submit them
    alongside the query."""
    query = _host_of(target) or (target or "").strip()
    if not query:
        return {"query": "", "results": [], "total": 0}
    try:
        async with http_client.async_client(
            follow_redirects=True,
            timeout=httpx.Timeout(20.0),
        ) as client:
            home = await client.get("https://ahmia.fi/")
            token = dict(_HIDDEN_INPUT_RE.findall(home.text))
            r = await client.get("https://ahmia.fi/search/", params={"q": query, **token})
        # If the token was missing/rejected, Ahmia bounces back to the homepage.
        if r.status_code != 200:
            return {"query": query, "results": [], "total": 0, "error": f"Ahmia HTTP {r.status_code}"}
        if "/search/" not in str(r.url):
            return {"query": query, "results": [], "total": 0, "error": "Ahmia rejected the search request"}
        body = r.text
    except Exception as exc:
        log.warning("ahmia error: %s", exc)
        return {"query": query, "results": [], "total": 0, "error": str(exc)[:120]}

    results: list[dict] = []
    seen: set[str] = set()
    # Ahmia renders one block per hit; tolerate markup drift by splitting on the
    # result class and extracting fields defensively.
    for block in re.split(r'class="result"', body)[1:]:
        m = re.search(r"redirect_url=([^\"&]+)", block)
        url = urllib.parse.unquote(m.group(1)) if m else ""
        if ".onion" not in url:
            cm = re.search(r"<cite[^>]*>(.*?)</cite>", block, re.I | re.S)
            url = re.sub(r"<[^>]+>", "", cm.group(1)).strip() if cm else url
        if ".onion" not in url:
            om = _ONION_RE.search(block)
            url = ("http://" + om.group(0)) if om else ""
        if not url or ".onion" not in url or url in seen:
            continue
        seen.add(url)
        tm = re.search(r"<h4[^>]*>(.*?)</h4>", block, re.I | re.S)
        title = re.sub(r"<[^>]+>", "", tm.group(1)).strip() if tm else ""
        pm = re.search(r"<p[^>]*>(.*?)</p>", block, re.I | re.S)
        snippet = re.sub(r"<[^>]+>", "", pm.group(1)).strip()[:160] if pm else ""
        results.append({"title": (title[:120] or "(untitled)"), "url": url[:200], "snippet": snippet})
        if len(results) >= 25:
            break
    return {"query": query, "results": results, "total": len(results)}


_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
# A real hostname: dot-separated labels, no spaces. Filters out error strings
# (e.g. "API count exceeded …") that some theHarvester sources leak into hosts.
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,}$")


def _sync_theharvester_keys(creds: dict) -> None:
    """Write every configured keyed source into theHarvester's api-keys.yaml so
    those sources actually work. The user dir (~/.theHarvester) takes precedence
    over /etc; we seed from the existing config so other stanzas are preserved.
    Stanza/field shapes (key, id+secret, email+key, …) come from the registry."""
    from src.osint.api_services import keys_to_sync
    to_sync = keys_to_sync(creds)
    if not to_sync:
        return
    try:
        import yaml as _yaml
        from pathlib import Path
        cfg_dir = Path.home() / ".theHarvester"
        cfg = cfg_dir / "api-keys.yaml"
        data: dict = {}
        for src in (cfg, Path("/etc/theHarvester/api-keys.yaml")):
            try:
                loaded = _yaml.safe_load(src.read_text())
                if isinstance(loaded, dict):
                    data = loaded
                    break
            except Exception:
                continue
        apikeys = data.get("apikeys")
        if not isinstance(apikeys, dict):
            apikeys = data["apikeys"] = {}
        changed = False
        for stanza_name, vals in to_sync:
            stanza = apikeys.get(stanza_name)
            if not isinstance(stanza, dict):
                stanza = apikeys[stanza_name] = {}
            for field, value in vals.items():
                if stanza.get(field) != value:
                    stanza[field] = value
                    changed = True
        if changed:
            cfg_dir.mkdir(exist_ok=True)
            cfg.write_text(_yaml.safe_dump(data, default_flow_style=False))
    except Exception as exc:
        log.warning("could not sync theHarvester keys: %s", exc)


_TH_SOURCES_CACHE: dict[str, frozenset[str]] = {}


async def _supported_th_sources(binary: str) -> frozenset[str]:
    """Source ids the installed theHarvester actually advertises in its `-h` help.

    Used to filter our `-b` list so an unknown source (names drift between
    versions) can't abort the whole run. Returns an empty set when the probe
    fails or finds nothing — callers treat that as "don't filter". Cached per
    binary path so the probe runs once."""
    if binary in _TH_SOURCES_CACHE:
        return _TH_SOURCES_CACHE[binary]
    from src.osint.api_services import VALID_SOURCE_IDS
    help_text = ""
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-h", timeout=15,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        help_text = (out or b"").decode("utf-8", "replace")
    except Exception:
        pass
    # A source is "supported" if its exact id appears as a token in the help.
    result = frozenset(
        s for s in VALID_SOURCE_IDS if re.search(rf"\b{re.escape(s)}\b", help_text)
    )
    _TH_SOURCES_CACHE[binary] = result
    return result


async def theharvester(target: str, sources: list[str] | None = None) -> dict:
    """Run theHarvester across passive sources for emails/hosts/IPs.

    `sources` is the caller-selected list of theHarvester `-b` source ids; keyed
    sources without configured creds are dropped (see api_services.resolve_sources).
    When None, the default is the keyless base plus every configured keyed source.

    Best-effort: if the binary isn't installed or it times out, returns a status
    note instead of failing the scan. theHarvester is passive (queries public
    sources and search engines — it does not connect to the target)."""
    from src.osint.api_services import resolve_sources
    from src.osint.breach import _load_creds
    domain = _host_of(target)
    binary = shutil.which("theHarvester") or shutil.which("theharvester")
    if not binary:
        return {"installed": False, "emails": [], "hosts": [], "ips": []}

    # Push every configured key into theHarvester's api-keys.yaml, then build the
    # `-b` source list (keyless base + the selected, configured keyed sources).
    creds = _load_creds()
    _sync_theharvester_keys(creds)
    sources_csv = resolve_sources(sources, creds)

    # Drop any source the INSTALLED theHarvester doesn't advertise — an unknown
    # `-b` name makes it abort the whole run ("[!] Invalid source") and write no
    # output. Robust across versions; if the probe fails we leave the list as-is.
    supported = await _supported_th_sources(binary)
    if supported:
        kept = [s for s in sources_csv.split(",") if s in supported]
        if kept:
            sources_csv = ",".join(kept)

    # Run each source as its OWN theHarvester process, concurrently — instead of one
    # batched `-b a,b,c` under a single wall where one slow/broken source (a dead
    # keyless API, a rate-limited engine) starved every other source and the whole
    # run timed out with zero output. Per-source isolation is why discover reliably
    # harvests the emails our batched run dropped. Each source gets its own budget.
    src_list = [s for s in sources_csv.split(",") if s]
    if not src_list:
        return {"installed": True, "emails": [], "hosts": [], "ips": [],
                "sources": "", "error": "no usable theHarvester sources"}
    # theHarvester truncates -f at the first "."; keep the base dot-free (per source).
    safe = re.sub(r"[^a-z0-9]+", "_", domain)
    sem = asyncio.Semaphore(6)          # bound concurrent theHarvester processes

    async def _run_one(source: str) -> dict | None:
        # Unique per-run temp DIR (mkdtemp: atomic, 0700) instead of a predictable
        # pid-based path. Two concurrent same-domain scans used to compute identical
        # bases and read/delete each other's output (data bleed across engagements),
        # and the predictable /tmp name was a symlink-TOCTOU vector. See audit M6.
        tmpdir = tempfile.mkdtemp(prefix=f"th_{safe}_{source}_")
        base = os.path.join(tmpdir, "out")
        async with sem:
            try:
                await audit_exec.run_with_timeout(
                    binary, "-d", domain, "-b", source, "-f", base, timeout=45,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            except Exception:
                return None
        one: dict | None = None
        try:
            with open(base + ".json", encoding="utf-8") as f:
                one = json.load(f)
        except Exception:
            one = None
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        return one

    results = await asyncio.gather(*(_run_one(s) for s in src_list))

    # Merge every source's output; a per-source failure just contributes nothing.
    data: dict = {"emails": [], "hosts": [], "ips": []}
    ok_sources: list[str] = []
    for src, one in zip(src_list, results):
        if not isinstance(one, dict):
            continue
        ok_sources.append(src)
        data["emails"].extend(one.get("emails") or [])
        data["hosts"].extend(one.get("hosts") or [])
        data["ips"].extend(one.get("ips") or [])
    sources_csv = ",".join(ok_sources)

    # Every source failed/timed out → surface it instead of a silent "0 results".
    if not ok_sources:
        return {"installed": True, "sources": ",".join(src_list),
                "error": "theHarvester: all sources failed or timed out",
                "emails": [], "hosts": [], "ips": []}

    emails = sorted({str(e).strip().lower() for e in (data.get("emails") or []) if e})
    hosts: list[dict] = []
    seen: set[str] = set()
    for h in (data.get("hosts") or []):
        s = str(h).strip()
        # Strip a leaked URL-encoded slash prefix (%2F / 2F) that some sources put
        # in front of real subdomains. Matched case-sensitively on the capital F
        # signature so genuine hosts like "2fa.example.com" are left alone.
        s = re.sub(r"^(?:%2[fF]|2F)", "", s)
        if not s:
            continue
        host, _, ip = s.partition(":")
        host = host.strip().lower()
        if host in seen or not _HOSTNAME_RE.match(host):
            continue
        ip = ip.strip()
        seen.add(host)
        hosts.append({"host": host, "ip": ip if _IPV4_RE.match(ip) else ""})
    ips = sorted({str(i).strip() for i in (data.get("ips") or []) if i})
    return {"installed": True, "emails": emails[:200], "hosts": hosts[:500],
            "ips": ips[:200], "total_hosts": len(hosts), "sources": sources_csv}


async def _ptr_lookup(client: httpx.AsyncClient, ip: str) -> str:
    """Reverse-DNS (PTR) for an IPv4 via DoH."""
    octs = ip.split(".")
    if len(octs) != 4:
        return ""
    res = await _doh(client, ".".join(reversed(octs)) + ".in-addr.arpa", "PTR")
    return res[0].rstrip(".") if res else ""


async def _asn_for_ip(client: httpx.AsyncClient, ip: str) -> dict:
    """IP → ASN / prefix / country / org via Team Cymru's passive DNS service
    (no API key, no target contact). Returns {} on failure."""
    octs = ip.split(".")
    if len(octs) != 4:
        return {}
    txt = await _doh(client, ".".join(reversed(octs)) + ".origin.asn.cymru.com", "TXT")
    if not txt:
        return {}
    fields = [f.strip() for f in str(txt[0]).split("|")]
    asn = fields[0].split()[0] if fields and fields[0] else ""
    prefix = fields[1] if len(fields) > 1 else ""
    cc = fields[2] if len(fields) > 2 else ""
    org = ""
    if asn:
        nm = await _doh(client, f"AS{asn}.asn.cymru.com", "TXT")
        if nm:
            org = re.sub(r",\s*[A-Z]{2}$", "", str(nm[0]).split("|")[-1].strip())
    return {"asn": asn, "prefix": prefix, "cc": cc, "org": org}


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


async def dnstwist_scan(target: str) -> dict:
    """Typosquat / lookalike-domain detection via dnstwist (registered permutations
    only). Passive: it permutes the name and DNS-resolves, never touching the target.
    Lookalikes that have MX are flagged — they can receive mail (phishing-capable)."""
    domain = _host_of(target)
    if not domain or domain.startswith("-"):
        return {"installed": True, "registered": [], "count": 0, "with_mx": 0}
    binary = shutil.which("dnstwist")
    if not binary:
        return {"installed": False, "registered": [], "count": 0, "with_mx": 0}
    # High-signal phishing fuzzers only — excludes the high-volume ones
    # (insertion/subdomain/dictionary/…) so the DNS resolution stays fast.
    fuzzers = "homoglyph,transposition,omission,repetition,hyphenation,bitsquatting,replacement,addition,vowel-swap,tld-swap"
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-r", "-f", "json", "-t", "50", "--fuzzers", fuzzers, "--", domain,
            timeout=90,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "dnstwist timed out", "registered": [], "count": 0, "with_mx": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "registered": [], "count": 0, "with_mx": 0}

    try:
        rows = json.loads(out.decode("utf-8", "replace") or "[]")
    except Exception:
        return {"installed": True, "error": "could not parse dnstwist output", "registered": [], "count": 0, "with_mx": 0}

    registered: list[dict] = []
    for r in rows:
        if not isinstance(r, dict) or r.get("fuzzer") == "*original":
            continue
        dom = str(r.get("domain", "")).strip().lower()
        if not dom or dom == domain:
            continue
        registered.append({
            "domain": dom,
            "fuzzer": str(r.get("fuzzer", "")),
            "ips": [str(x) for x in (r.get("dns_a") or [])][:4],
            "mx": [str(x).rstrip(".") for x in (r.get("dns_mx") or [])][:3],
            "ns": [str(x).rstrip(".") for x in (r.get("dns_ns") or [])][:3],
        })

    # Pull the full DNS picture for each squatting domain — fill any A/NS/MX the
    # dnstwist build didn't resolve (some don't return NS) via DoH. Light: only
    # missing fields, capped, concurrent.
    registered = registered[:200]
    if registered:
        sem = asyncio.Semaphore(10)
        async with httpx.AsyncClient() as client:
            async def _enrich(rec: dict) -> None:
                async with sem:
                    if not rec["ips"]:
                        rec["ips"] = [ip for ip in await _doh(client, rec["domain"], "A") if _IPV4_RE.match(ip)][:4]
                    if not rec["ns"]:
                        rec["ns"] = [x.rstrip(".") for x in await _doh(client, rec["domain"], "NS")][:3]
                    if not rec["mx"]:
                        rec["mx"] = [x.split()[-1].rstrip(".") for x in await _doh(client, rec["domain"], "MX") if x][:3]
            await asyncio.gather(*[_enrich(r) for r in registered])

    registered.sort(key=lambda x: (not x["mx"], x["domain"]))  # mail-capable first
    return {"installed": True, "registered": registered, "count": len(registered),
            "with_mx": sum(1 for r in registered if r["mx"])}


# Common bucket-name affixes used by orgs for S3/cloud storage. Applied to the
# domain's base label (and the dotless host) to build a candidate list. Passive:
# S3Scanner only probes bucket existence + ACLs, it never touches the target site.
_S3_AFFIXES = (
    "", "-prod", "-dev", "-staging", "-test", "-backup", "-backups", "-assets",
    "-static", "-media", "-images", "-data", "-files", "-public", "-private",
    "-uploads", "-logs", "-cdn", "-app", "-www",
)


def _s3_candidates(target: str) -> list[str]:
    """Derive candidate bucket names from a target domain (e.g. acme.com →
    acme, acmecom, acme-prod, acme-backup, …). Names are normalised to the S3
    charset (lowercase, [a-z0-9.-], 3-63 chars)."""
    host = _host_of(target)
    if host.startswith("www."):
        host = host[4:]
    base = host.split(".")[0]
    dotless = host.replace(".", "")
    roots = {r for r in (base, dotless) if r}
    cands: set[str] = set()
    for root in roots:
        for affix in _S3_AFFIXES:
            cands.add(root + affix)
        cands.add("www-" + root)
    valid = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    return sorted(c for c in cands if 3 <= len(c) <= 63 and valid.match(c))


def _s3_perm(b: dict, key: str) -> bool:
    """S3Scanner encodes ACL grants as uint8: 1=allowed, 0=denied, 2=unknown."""
    return b.get(key) == 1


# Providers S3Scanner can sweep. AWS + GCP are the named targets; the rest are
# S3-compatible namespaces it also understands. NOTE: Azure Blob Storage is NOT
# S3-compatible, so S3Scanner cannot enumerate it — Azure coverage needs cloud-enum.
# Every pass talks only to the cloud provider's storage API, never to the target's
# own infrastructure.
_S3_PROVIDERS = ("aws", "gcp", "digitalocean", "dreamhost", "linode")


def _s3_parse_buckets(out: bytes, provider: str) -> list[dict]:
    """Parse S3Scanner JSONL stdout into bucket dicts tagged with `provider`.
    Keeps only buckets that exist and maps ACL grants to a compact vocabulary
    the UI + report render ('public-*' = AllUsers/anyone, 'auth-read' =
    AuthenticatedUsers/any cloud account). Permission order = worst-first."""
    buckets: list[dict] = []
    for line in out.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            b = json.loads(line).get("bucket") or {}
        except Exception:
            continue
        if not isinstance(b, dict) or b.get("exists") != 1:
            continue
        perms: list[str] = []
        if _s3_perm(b, "perm_all_users_write"):
            perms.append("public-write")
        if _s3_perm(b, "perm_all_users_full_control") or _s3_perm(b, "perm_auth_users_full_control"):
            perms.append("full-control")
        if _s3_perm(b, "perm_all_users_read"):
            perms.append("public-read")
        if _s3_perm(b, "perm_auth_users_read") or _s3_perm(b, "perm_auth_users_write"):
            perms.append("auth-read")
        # "open" = exposed to the public (AllUsers) or world-writable / world-full-control.
        is_open = any(p in ("public-read", "public-write", "full-control") for p in perms)
        buckets.append({
            "name": str(b.get("name", "")),
            "provider": provider,
            "region": str(b.get("region", "") or ""),
            "permissions": perms,
            "open": is_open,
        })
    return buckets


async def _s3_run_provider(binary: str, provider: str, tmp_path: str) -> tuple[list[dict], str]:
    """Run one S3Scanner pass for `provider` over the candidate bucket-file.
    Returns (buckets, error); error is "" on success. Never raises — a failed
    provider must not sink the whole sweep."""
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-bucket-file", tmp_path, "-json", "-threads", "8", "-provider", provider,
            timeout=90,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return [], f"{provider} timed out"
    except Exception as exc:
        return [], f"{provider}: {str(exc)[:100]}"
    return _s3_parse_buckets(out, provider), ""


async def s3scanner_scan(target: str) -> dict:
    """Open cloud-storage discovery via S3Scanner across every supported provider
    (AWS, GCP, and S3-compatible namespaces) in parallel. Generates candidate
    bucket names from the target domain and probes each for existence + public/auth
    ACL grants (read/write/full-control). It only checks bucket metadata + ACLs on
    the cloud provider's own API — it never connects to the target's own
    infrastructure.

    Returns existing buckets (each tagged with its `provider`) and their exposure;
    `open_count` counts those granting access to public ('AllUsers') or any-account
    ('AuthenticatedUsers') principals — the real findings."""
    binary = shutil.which("s3scanner")
    if not binary:
        return {"installed": False, "buckets": [], "candidates_scanned": 0, "open_count": 0}

    candidates = _s3_candidates(target)
    if not candidates:
        return {"installed": True, "buckets": [], "candidates_scanned": 0, "open_count": 0}

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("\n".join(candidates) + "\n")
            tmp_path = fh.name
        # Sweep every provider in parallel; each pass is independently capped/guarded.
        passes = await asyncio.gather(
            *(_s3_run_provider(binary, p, tmp_path) for p in _S3_PROVIDERS)
        )
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    buckets: list[dict] = []
    errors: list[str] = []
    seen: set[tuple] = set()
    for bks, err in passes:
        if err:
            errors.append(err)
        for b in bks:
            key = (b["provider"], b["name"])
            if key in seen:
                continue
            seen.add(key)
            buckets.append(b)

    # Worst-exposed first: write > full-control > public-read > auth-read > locked.
    _rank = {"public-write": 4, "full-control": 3, "public-read": 2, "auth-read": 1}
    def _sev(x: dict) -> int:
        return max((_rank.get(p, 0) for p in x["permissions"]), default=0)
    buckets.sort(key=lambda x: (-_sev(x), x["provider"], x["name"]))
    open_count = sum(1 for x in buckets if x["open"])

    result = {"installed": True, "buckets": buckets,
              "candidates_scanned": len(candidates), "open_count": open_count}
    # Only surface an error when EVERY provider pass failed and nothing was found
    # (partial failures are normal — a provider may be unreachable).
    if errors and len(errors) == len(_S3_PROVIDERS) and not buckets:
        result["error"] = errors[0]
    return result


# ── Multi-cloud asset exposure (cloud-enum) ──────────────────────────────────
# cloud-enum brute-forces AWS + Azure + GCP namespaces for a keyword — crucially
# it covers AZURE (Blob/Files/Vaults/Web Apps), which S3Scanner structurally
# cannot. Keyless. We bound runtime with a small custom mutation list (-m) and a
# hard timeout; cloud-enum appends to its JSON logfile as it goes, so a timeout
# still yields partial findings. Like S3Scanner it only touches the cloud
# providers' own APIs, never the target's infrastructure.
_CLOUD_ENUM_MUTATIONS = (
    "prod", "dev", "staging", "test", "backup", "backups", "assets", "static",
    "media", "images", "data", "files", "public", "private", "uploads", "logs",
    "cdn", "app", "www",
)


def _cloud_enum_keyword(target: str) -> str:
    """Derive a single safe keyword (the registrable label) for cloud-enum, which
    does its own mutation. Validated charset so it can't inject CLI args."""
    host = _host_of(target)
    if host.startswith("www."):
        host = host[4:]
    base = host.split(".")[0]
    return base if re.match(r"^[a-z0-9][a-z0-9-]{0,39}$", base) else ""


def _cloud_enum_parse(text: str) -> tuple[list[dict], int]:
    """Parse cloud-enum's JSON logfile (one object per line, '#'-prefixed header
    lines skipped) into deduped findings. Each line: {platform, msg, target,
    access}. 'public'/'open' access (or msg) = the real exposure finding."""
    findings: list[dict] = []
    seen: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        url = str(o.get("target") or "")
        if not url or url in seen:
            continue
        seen.add(url)
        access = str(o.get("access") or "").lower()
        msg = str(o.get("msg") or "")
        is_open = (access in ("public", "open")
                   or "open" in msg.lower() or "public" in msg.lower())
        findings.append({
            "platform": str(o.get("platform") or ""),
            "type": msg,
            "url": url,
            "access": "public" if is_open else (access or "protected"),
        })
    open_count = sum(1 for f in findings if f["access"] == "public")
    return findings, open_count


async def cloud_enum_scan(target: str) -> dict:
    """Multi-cloud (AWS + Azure + GCP) asset exposure discovery via cloud-enum.
    Brute-forces storage/app/vault namespaces from the target's keyword across a
    bounded mutation list. Returns discovered cloud assets and their access;
    `open_count` counts publicly-accessible ones — the real findings."""
    binary = shutil.which("cloud_enum")
    if not binary:
        return {"installed": False, "findings": [], "open_count": 0, "keyword": ""}

    keyword = _cloud_enum_keyword(target)
    if not keyword:
        return {"installed": True, "findings": [], "open_count": 0, "keyword": ""}

    mut_path = log_path = ""
    err = None
    text = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as mf:
            mf.write("\n".join(_CLOUD_ENUM_MUTATIONS) + "\n")
            mut_path = mf.name
        fd, log_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            await audit_exec.run_with_timeout(
                binary, "-k", keyword, "-m", mut_path, "-t", "10", "-f", "json", "-l", log_path,
                timeout=240,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
        except asyncio.TimeoutError:
            # Partial logfile is still parsed below — cloud-enum appends as it finds.
            pass
        try:
            with open(log_path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            pass
    except Exception as exc:
        err = str(exc)[:120]
    finally:
        for p in (mut_path, log_path):
            if p:
                try:
                    os.unlink(p)
                except OSError:
                    pass

    if err:
        return {"installed": True, "error": err, "findings": [], "open_count": 0, "keyword": keyword}
    findings, open_count = _cloud_enum_parse(text)
    return {"installed": True, "keyword": keyword, "findings": findings, "open_count": open_count}


async def subfinder_scan(target: str) -> dict:
    """Passive subdomain enumeration via subfinder, which aggregates ~30+ passive
    sources (many we don't query directly). Best-effort: returns installed:False if
    the binary is missing. `-all` enables every source; subfinder is passive — it
    queries third-party data providers and never connects to the target."""
    domain = _host_of(target)
    binary = shutil.which("subfinder")
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-d", domain, "-silent", "-all", "-json", timeout=120,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "subfinder timed out", "subdomains": [], "count": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}

    subs: list[dict] = []
    seen: set[str] = set()
    for line in out.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        host = ""
        if line.startswith("{"):
            try:
                host = str(json.loads(line).get("host", "")).strip().lower()
            except Exception:
                continue
        else:
            host = line.lower()
        # In-scope subdomains only; filter junk that fails the hostname shape.
        if (not host or host in seen or not _HOSTNAME_RE.match(host)
                or not (host == domain or host.endswith("." + domain))):
            continue
        seen.add(host)
        subs.append({"host": host, "ip": ""})
    subs.sort(key=lambda s: s["host"])
    return {"installed": True, "subdomains": subs[:1000], "count": len(subs)}


_AMASS_DB = os.path.expanduser("~/.config/amass/asset.db")
# amass v5 passive enum can hang (known upstream issue) and may fork a background daemon; bound
# the run and kill the whole process group so nothing is left orphaned. Override with
# HANNIBAL_AMASS_TIMEOUT (seconds).
_AMASS_TIMEOUT = max(30.0, float(os.getenv("HANNIBAL_AMASS_TIMEOUT", "180") or 180))


def _kill_process_group(proc) -> None:
    """SIGKILL the child's whole process group (amass may fork a daemon), falling back to the
    single process. Best-effort — never raises."""
    import signal as _signal
    try:
        os.killpg(os.getpgid(proc.pid), _signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


async def amass_scan(target: str) -> dict:
    """Passive subdomain enumeration via amass v5.

    amass v5 stores results in a SQLite DB (~/.config/amass/asset.db) instead
    of printing to stdout (breaking change from v3/v4). We run the enum, then
    query the DB for FQDNs matching the target domain."""
    domain = _host_of(target)
    # Kali's /usr/bin/amass is a wrapper that runs `sudo libpostal_data download`
    # on first invocation — hangs without a tty. Use the real binary directly.
    binary = None
    for p in ("/usr/lib/amass/amass", shutil.which("amass")):
        if p and os.path.isfile(p):
            binary = p
            break
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}

    proc = None
    timed_out = False
    try:
        proc = await audit_exec.create_subprocess_exec(
            binary, "enum", "-passive", "-d", domain,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,   # own process group → we can kill amass AND any daemon it forks
        )
        try:
            await asyncio.wait_for(proc.wait(), timeout=_AMASS_TIMEOUT)
        except asyncio.TimeoutError:
            # amass hung; whatever it found so far is already persisted in the asset DB, so we
            # kill it (below) and still read the partial results rather than returning nothing.
            timed_out = True
            log.warning("amass passive enum for %s exceeded %.0fs — killing its process group",
                        domain, _AMASS_TIMEOUT)
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}
    finally:
        if proc and proc.returncode is None:
            _kill_process_group(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)   # reap so it's not a zombie
            except Exception:
                pass

    subs = await asyncio.to_thread(_read_amass_db, domain)
    return {"installed": True, "subdomains": subs[:2000], "count": len(subs), "timed_out": timed_out}


def _read_amass_db(domain: str) -> list[dict]:
    """Read subdomains for *domain* from the amass v5 SQLite asset DB."""
    import sqlite3
    db_path = _AMASS_DB
    if not os.path.isfile(db_path):
        return []
    try:
        conn = sqlite3.connect(db_path, timeout=5)
        rows = conn.execute(
            "SELECT DISTINCT fqdn FROM fqdn WHERE fqdn LIKE ? OR fqdn = ?",
            (f"%.{domain}", domain),
        ).fetchall()
        conn.close()
    except Exception:
        return []
    seen: set[str] = set()
    subs: list[dict] = []
    for (host_raw,) in rows:
        host = host_raw.strip().lower()
        if not host or host in seen or not _HOSTNAME_RE.match(host):
            continue
        seen.add(host)
        subs.append({"host": host, "ip": ""})
    subs.sort(key=lambda s: s["host"])
    return subs


async def sublist3r_scan(target: str) -> dict:
    """Passive subdomain enumeration via sublist3r. Queries Google, Yahoo, Bing,
    Baidu, Virustotal, DNSdumpster, and others — catches subs that subfinder and
    theHarvester miss. Returns installed:False if the binary is missing."""
    domain = _host_of(target)
    binary = shutil.which("sublist3r")
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-d", domain, "-n", timeout=180,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "sublist3r timed out", "subdomains": [], "count": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}

    subs: list[dict] = []
    seen: set[str] = set()
    for line in out.decode("utf-8", "replace").splitlines():
        host = line.strip().lower()
        if (not host or host in seen or not _HOSTNAME_RE.match(host)
                or not (host == domain or host.endswith("." + domain))):
            continue
        seen.add(host)
        subs.append({"host": host, "ip": ""})
    subs.sort(key=lambda s: s["host"])
    return {"installed": True, "subdomains": subs[:2000], "count": len(subs)}


async def dnsrecon_scan(target: str) -> dict:
    """Standard DNS enumeration via dnsrecon -t std. Finds hosts from SOA, NS, MX,
    SRV, and TXT records that pure subdomain tools miss (e.g. _sip._tcp, _xmpp,
    _kerberos SRV targets)."""
    domain = _host_of(target)
    binary = shutil.which("dnsrecon")
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-d", domain, "-t", "std", "-j", "/dev/stdout", timeout=120,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "dnsrecon timed out", "subdomains": [], "count": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}

    subs: list[dict] = []
    seen: set[str] = set()
    raw = out.decode("utf-8", "replace").strip()
    try:
        records = json.loads(raw) if raw.startswith("[") else []
    except Exception:
        records = []
    for rec in records:
        for key in ("name", "target", "mname", "exchange"):
            host = str(rec.get(key, "")).strip().rstrip(".").lower()
            if (not host or host in seen or not _HOSTNAME_RE.match(host)
                    or not (host == domain or host.endswith("." + domain))):
                continue
            ip = str(rec.get("address", "")).strip()
            seen.add(host)
            subs.append({"host": host, "ip": ip if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) else ""})
    subs.sort(key=lambda s: s["host"])
    return {"installed": True, "subdomains": subs[:2000], "count": len(subs)}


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


def _emails_from_collected(collected: dict) -> list[str]:
    """Aggregate discovered email addresses across the passive checks."""
    out: set[str] = set()
    out.update(str(e).lower() for e in ((collected.get("theharvester") or {}).get("emails") or []))
    out.update(str(e).lower() for e in ((collected.get("rdap") or {}).get("emails") or []))
    out.update(str(e).lower() for e in ((collected.get("content_harvest") or {}).get("emails") or []))
    for p in ((collected.get("people") or {}).get("people") or []):
        if isinstance(p, dict) and p.get("email"):
            out.add(str(p["email"]).lower())
    wp = (collected.get("whois") or {}).get("parsed") or {}
    for v in wp.values():
        if isinstance(v, str) and "@" in v:
            out.add(v.strip().lower())
    return sorted(e for e in out if "@" in e and "." in e.split("@")[-1])


async def github_osint(target: str, company_name: str = "") -> dict:
    """GitHub code-search recon: subdomains, endpoints, and repos that mention the target,
    then scan the most relevant repos for leaked secrets with trufflehog. Passive (reads
    public GitHub via the API). Needs a GitHub token (github_api_key / GITHUB_TOKEN)."""
    key = _api_key("github_api_key", "GITHUB_TOKEN")
    if not key:
        return {"configured": False}
    domain = _host_of(target)
    if not domain or _IPV4_RE.match(domain):
        return {"configured": True, "skipped": "needs a domain, not an IP"}
    headers = {"Authorization": f"Bearer {key}",
               "Accept": "application/vnd.github.text-match+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "hannibal-osint"}
    esc = re.escape(domain)
    sub_re = re.compile(rf"\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+{esc})\b", re.I)
    url_re = re.compile(rf"https?://[^\s\"'<>)]*{esc}[^\s\"'<>)]*", re.I)
    subs: set[str] = set()
    endpoints: set[str] = set()
    repos: list[str] = []
    seen: set[str] = set()
    try:
        async with httpx.AsyncClient() as client:
            for page in range(1, 4):                          # up to 3 pages, bounded
                r = await client.get(
                    "https://api.github.com/search/code",
                    params={"q": f'"{domain}"', "per_page": 100, "page": page},
                    headers=headers, timeout=_TIMEOUT)
                if r.status_code == 401:
                    return {"configured": True, "error": "invalid GitHub token"}
                if r.status_code in (403, 422):               # rate-limited or query rejected — stop politely
                    break
                if r.status_code != 200:
                    return {"configured": True, "error": f"GitHub HTTP {r.status_code}"}
                items = r.json().get("items", [])
                for it in items:
                    full = (it.get("repository") or {}).get("full_name")
                    if full and full not in seen:
                        seen.add(full); repos.append(full)
                    for tm in it.get("text_matches", []):
                        frag = tm.get("fragment", "") or ""
                        for m in sub_re.findall(frag):
                            h = m.lower().rstrip(".")
                            if h != domain and len(h) <= 253:
                                subs.add(h)
                        for u in url_re.findall(frag):
                            endpoints.add(u[:200])
                if len(items) < 100:
                    break
                await asyncio.sleep(2)                         # search API is ~30 req/min
    except Exception as exc:
        return {"configured": True, "error": str(exc)[:120]}

    secrets = await _trufflehog_repos(repos, key)
    return {"configured": True, "subdomains": sorted(subs)[:500],
            "endpoints": sorted(endpoints)[:200], "repos": repos[:30],
            "secrets": secrets, "count": len(subs)}


# trufflehog phase bounds. More repos = better coverage, but a few large histories could
# blow up the passive run, so the repo count is capped AND the whole phase is wall-clock
# budgeted (per-repo is bounded too). Tune _MAX_REPOS up for deeper (slower) coverage.
_TRUFFLEHOG_MAX_REPOS = 5
_TRUFFLEHOG_TOTAL_BUDGET = 150.0   # seconds across all scanned repos
_TRUFFLEHOG_PER_REPO = 45.0        # seconds cap for any single repo


async def _trufflehog_repos(repos: list[str], token: str,
                            max_repos: int = _TRUFFLEHOG_MAX_REPOS) -> list[dict]:
    """Scan the most-relevant GitHub repos for verified secrets with trufflehog. Best-effort:
    silently skips if trufflehog isn't installed. Bounded three ways so a large history can't
    hang the passive run (the amass lesson): at most `max_repos` repos, ≤45s each, and a hard
    overall wall-clock budget across the whole phase."""
    binary = shutil.which("trufflehog")
    if not binary or not repos:
        return []
    found: list[dict] = []
    env = {**os.environ, "GITHUB_TOKEN": token}
    loop = asyncio.get_event_loop()
    deadline = loop.time() + _TRUFFLEHOG_TOTAL_BUDGET
    for full in repos[:max_repos]:
        remaining = deadline - loop.time()
        if remaining <= 1:                 # overall budget spent — stop rather than start another
            break
        try:
            out = await audit_exec.run_with_timeout(
                binary, "github", f"--repo=https://github.com/{full}",
                "--results=verified", "--json", "--no-update",
                timeout=min(_TRUFFLEHOG_PER_REPO, remaining),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env=env)
        except asyncio.TimeoutError:
            continue
        except Exception:
            continue
        for line in (out or b"").splitlines():
            try:
                rec = json.loads(line)
            except (ValueError, TypeError):
                continue
            meta = ((rec.get("SourceMetadata") or {}).get("Data") or {}).get("Github") or {}
            found.append({"repo": full, "detector": rec.get("DetectorName", ""),
                          "file": meta.get("file", ""), "link": meta.get("link", ""),
                          "verified": bool(rec.get("Verified"))})
            if len(found) >= 50:
                return found
    return found


async def msftrecon(target: str) -> dict:
    """Microsoft 365 / Entra tenant mapping from a domain — purely passive (queries
    Microsoft's public login endpoints, never the target's own hosts). Reveals whether the
    org is on M365, the tenant id, and the federation type (managed cloud vs ADFS)."""
    domain = _host_of(target)
    if not domain or _IPV4_RE.match(domain):
        return {"skipped": "needs a domain"}
    out: dict = {"domain": domain, "uses_m365": False}
    try:
        async with httpx.AsyncClient() as client:
            realm = await client.get(
                "https://login.microsoftonline.com/getuserrealm.srf",
                params={"login": f"nobody@{domain}", "xml": "1"},
                timeout=_TIMEOUT, headers={"User-Agent": "hannibal-osint"})
        xml = realm.text if realm.status_code == 200 else ""
    except Exception as exc:
        return {"domain": domain, "error": str(exc)[:120]}

    def _tag(name: str) -> str:
        m = re.search(rf"<{name}>(.*?)</{name}>", xml, re.I | re.S)
        return m.group(1).strip() if m else ""
    ns = _tag("NameSpaceType")
    out["namespace_type"] = ns
    out["uses_m365"] = ns.lower() in ("managed", "federated")
    out["federation_brand"] = _tag("FederationBrandName")
    out["cloud"] = _tag("CloudInstanceName")
    if ns.lower() == "federated":
        out["federation"] = "ADFS / federated"
        out["auth_url"] = _tag("AuthURL")
    elif ns.lower() == "managed":
        out["federation"] = "managed (cloud auth)"

    if out["uses_m365"]:
        try:
            async with httpx.AsyncClient() as client:
                oidc = await client.get(
                    f"https://login.microsoftonline.com/{domain}/.well-known/openid-configuration",
                    timeout=_TIMEOUT, headers={"User-Agent": "hannibal-osint"})
            if oidc.status_code == 200:
                m = re.search(r"/([0-9a-f-]{36})/", oidc.json().get("issuer", ""))
                if m:
                    out["tenant_id"] = m.group(1)
        except Exception:
            pass
    return out


async def otx_urls(target: str) -> dict:
    """Historical URLs for the domain from AlienVault OTX (keyless) — a second passive URL
    source alongside the Wayback Machine, widening endpoint/parameter discovery."""
    domain = _host_of(target)
    if not domain or _IPV4_RE.match(domain):
        return {"skipped": "needs a domain"}
    urls: list[str] = []
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list",
                params={"limit": 500, "page": 1},
                timeout=_TIMEOUT, headers={"User-Agent": "hannibal-osint"})
        if r.status_code != 200:
            return {"error": f"OTX HTTP {r.status_code}", "urls": [], "count": 0}
        for row in r.json().get("url_list", []):
            u = row.get("url")
            if u:
                urls.append(u[:300])
    except Exception as exc:
        return {"error": str(exc)[:120], "urls": [], "count": 0}
    urls = sorted(set(urls))
    return {"urls": urls[:500], "count": len(urls)}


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
