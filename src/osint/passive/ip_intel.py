"""IP / ASN intelligence (passive).

ASN + reverse-IP lookups (HackerTarget), Team Cymru IP→ASN + PTR over DoH, and
the key-gated third-party host-enrichment services (Shodan, Shodan InternetDB,
Censys, AbuseIPDB). Every call queries a third party about the target's IP — it
never touches the target's own infrastructure.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re

import httpx

from src.osint import audit_exec, http_client
from src.safeguards.redact import clean_error

from ._common import (
    _TIMEOUT,
    _api_key,
    _doh,
    _host_of,
    _ht_get,
    _resolve_ip_async,
)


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


# ── Key-gated third-party enrichment (Shodan / Censys / AbuseIPDB) ────────────
# These query an external API about the target's IP — they never touch the
# target itself, so they stay in the passive set. Each is only scheduled when its
# key is configured (see run_passive), so unconfigured services produce no noise.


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
        return {"error": clean_error(exc, 120)}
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
        return {"configured": True, "error": clean_error(exc, 120)}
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
        return {"configured": True, "error": clean_error(exc, 120)}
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
        return {"configured": True, "error": clean_error(exc, 120)}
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
