"""Active OSINT checks — direct connections to the target.

These checks touch the target and may appear in server logs.
All checks are read-only (GET requests, socket connects) — no exploitation.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import shutil
import socket
from typing import AsyncIterator

import httpx

from src.osint import http_client
from src.osint.active_probe import (
    analyze_security_headers, host_in_scope, nmap_service_scan, tls_inspect,
)
from src.osint.cve_lookup import _fingerprint_products, lookup_cves
from src.osint.http_client import HostThrottle
from src.osint import audit_exec
from src.osint.wordlists import select_wordlist

log = logging.getLogger(__name__)

_TIMEOUT = httpx.Timeout(10.0)


def _host_of(target: str) -> str:
    """Bare hostname/IP from a target that may be a URL or host[:port]."""
    host = target.strip()
    if host.startswith("http"):
        host = host.split("//", 1)[1]
    return host.split("/")[0].split(":")[0].strip().lower()


def _throttled_get(client: httpx.AsyncClient, url: str,
                   throttle: "HostThrottle | None", host: str, **kw):
    """A GET wrapped in the per-host throttle when one is supplied, else a plain GET.

    Returns an async context-managed coroutine factory usable as `await _throttled_get(...)`."""
    async def _do():
        if throttle is not None:
            async with throttle.for_host(host):
                return await client.get(url, **kw)
        return await client.get(url, **kw)
    return _do()

# Common ports to probe — ordered by prevalence
_COMMON_PORTS = [80, 443, 22, 21, 25, 8080, 8443, 3306, 3389, 5432, 27017, 6379, 445, 110, 143]

_TECH_HEADERS = {
    "server": "Web Server",
    "x-powered-by": "Runtime",
    "x-generator": "Generator",
    "x-drupal-cache": "CMS: Drupal",
    "x-wp-total": "CMS: WordPress",
    "x-joomla": "CMS: Joomla",
    "cf-ray": "CDN: Cloudflare",
    "x-amz-request-id": "CDN/Host: AWS",
    "x-azure-ref": "CDN/Host: Azure",
    "x-vercel-id": "CDN: Vercel",
    "x-netlify": "CDN: Netlify",
}

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


async def _probe_url(client: httpx.AsyncClient, url: str, target_host: str,
                     throttle: "HostThrottle | None" = None) -> dict:
    try:
        r = await _throttled_get(client, url, throttle, _host_of(url),
                                 follow_redirects=True, timeout=_TIMEOUT)
        # Scope-gate redirects: if we were bounced off the target's own domain, don't
        # fingerprint the stranger we landed on — just record where it went.
        final_host = _host_of(str(r.url))
        if not host_in_scope(target_host, final_host):
            return {"url": str(r.url), "status": r.status_code,
                    "off_scope_redirect": final_host,
                    "redirect_chain": [str(h.url) for h in r.history]}
        title_m = _TITLE_RE.search(r.text[:4096])
        title = title_m.group(1).strip() if title_m else ""
        headers = dict(r.headers)
        tech: list[str] = []
        for h, label in _TECH_HEADERS.items():
            if h in headers:
                val = headers[h]
                tech.append(f"{label}: {val}" if ":" not in label else label)
        # Security-header analysis uses the RAW headers (incl. set-cookie) before we
        # strip cookies from the returned set — zero extra requests.
        try:
            cookies = r.headers.get_list("set-cookie")
        except Exception:
            cookies = []
        security = analyze_security_headers(headers, cookies)
        return {
            "url": str(r.url),
            "status": r.status_code,
            "title": title[:120],
            "headers": {k: v for k, v in headers.items() if k.lower() not in ("set-cookie",)},
            "technologies": tech,
            "security": security,
            "redirect_chain": [str(h.url) for h in r.history],
            "content_length": len(r.content),
        }
    except httpx.ConnectError:
        return {"url": url, "status": None, "error": "connection refused"}
    except Exception as exc:
        return {"url": url, "status": None, "error": str(exc)[:120]}


async def http_probe(target: str, throttle: "HostThrottle | None" = None) -> dict:
    base = target.rstrip("/")
    if not base.startswith("http"):
        urls = [f"http://{base}", f"https://{base}"]
    else:
        urls = [base]
    target_host = _host_of(target)

    async with http_client.async_client(verify=False) as client:
        results = await asyncio.gather(
            *[_probe_url(client, u, target_host, throttle) for u in urls])

    best = next((r for r in results if r.get("status") is not None), results[0] if results else {})
    return {"probes": results, "best": best}


async def _fetch_path(client: httpx.AsyncClient, base: str, path: str,
                      throttle: "HostThrottle | None" = None, referer: str = "") -> dict:
    try:
        kw = {"timeout": _TIMEOUT, "follow_redirects": False}
        if referer:
            kw["headers"] = {"Referer": referer}          # arrived from the homepage, like a browser
        r = await _throttled_get(client, f"{base}{path}", throttle, _host_of(base), **kw)
        if r.status_code < 400:
            return {"path": path, "status": r.status_code, "content": r.text[:2000]}
        return {"path": path, "status": r.status_code, "content": ""}
    except Exception as exc:
        return {"path": path, "status": None, "error": str(exc)[:80]}


async def common_paths(target: str, throttle: "HostThrottle | None" = None) -> dict:
    base = target.rstrip("/")
    if not base.startswith("http"):
        base = f"http://{base}"

    paths = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
             "/crossdomain.xml", "/humans.txt", "/security.txt",
             "/.git/HEAD", "/.env", "/wp-json", "/wp-login.php",
             "/graphql", "/api", "/swagger.json", "/openapi.json",
             "/.well-known/openid-configuration", "/actuator/health",
             "/server-status", "/phpinfo.php", "/config.json", "/.DS_Store",
             "/backup.zip", "/admin", "/login", "/.svn/entries",
             "/web.config", "/appsettings.json", "/debug", "/metrics"]

    # Two surely-nonexistent paths establish a soft-404 baseline: if the site returns a
    # success page for these, it answers <400 for EVERYTHING (SPA / catch-all / login wall),
    # and a naive "status<400 = found" would flag all 28 as false positives.
    bogus = [f"/{secrets.token_hex(10)}", f"/{secrets.token_hex(10)}.aspx"]

    async with http_client.async_client(verify=False) as client:
        # Warm up: hit the homepage first so the cookie jar seeds and the path probes
        # arrive with a plausible Referer — a burst of bare path GETs is a classic bot tell.
        referer = await http_client.warm_up(client, base)
        baselines = await asyncio.gather(
            *[_fetch_path(client, base, b, throttle, referer=referer) for b in bogus])
        results = await asyncio.gather(
            *[_fetch_path(client, base, p, throttle, referer=referer) for p in paths])

    live_bogus = [r for r in baselines if r.get("status") and r["status"] < 400 and r.get("content")]
    if live_bogus:
        # Catch-all site: keep only paths whose response clearly differs from the baseline
        # (different status, or a materially different body length) — those are real pages.
        b_status = live_bogus[0]["status"]
        b_len = len(live_bogus[0].get("content") or "")
        found = [
            r for r in results
            if r.get("status") and r["status"] < 400 and r.get("content")
            and (r["status"] != b_status
                 or abs(len(r.get("content") or "") - b_len) > max(80, int(b_len * 0.15)))
        ]
        return {"found": found, "checked": len(paths), "catch_all": True}

    found = [r for r in results if r.get("status") and r["status"] < 400 and r.get("content")]
    return {"found": found, "checked": len(paths)}


async def ffuf_discover(target: str, *, rate: int = 60, maxtime: int = 120,
                        technologies: list[str] | None = None) -> dict:
    """Content-discovery fuzz with ffuf against the target's web root — real directory/file
    discovery beyond the curated common_paths list. LOUD (a wordlist of requests), so it's
    for the opt-in, confirm-gated DEEP stage only; bounded by `-rate` and `-maxtime`.
    Best-effort: returns a note if ffuf or a wordlist isn't installed."""
    binary = shutil.which("ffuf")
    if not binary:
        return {"installed": False, "found": []}
    wordlist = select_wordlist(technologies)
    if not wordlist:
        return {"installed": True, "found": [], "error": "no wordlist found (install seclists or dirb)"}
    base = target.rstrip("/")
    if not base.startswith("http"):
        base = f"http://{base}"
    # Present a real rotating browser User-Agent instead of ffuf's default "Fuzz Faster U Fool"
    # scanner string (which trivially fingerprints the traffic). Shares the persona pool used by
    # the HTTP client + nmap's http NSE scripts.
    cmd = [binary, "-u", f"{base}/FUZZ", "-w", wordlist,
           "-H", f"User-Agent: {http_client.random_user_agent()}",
           "-mc", "200,204,301,302,307,401,403", "-t", "40",
           "-rate", str(max(1, rate)), "-maxtime", str(maxtime),
           "-of", "json", "-o", "/dev/stdout", "-s", "-noninteractive"]
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=maxtime + 30)
    except asyncio.TimeoutError:
        if proc:
            try:
                proc.kill()
            except Exception:
                pass
        return {"installed": True, "found": [], "error": "ffuf timed out"}
    except Exception as exc:
        return {"installed": True, "found": [], "error": str(exc)[:120]}
    try:
        data = json.loads(out.decode("utf-8", "replace") or "{}")
    except Exception:
        return {"installed": True, "found": []}
    seen: set[str] = set()
    found: list[dict] = []
    for r in data.get("results") or []:
        word = (r.get("input") or {}).get("FUZZ")
        if word is None:
            continue
        path = "/" + str(word).lstrip("/")
        if path in seen:
            continue
        seen.add(path)
        found.append({"path": path, "status": r.get("status"),
                      "url": r.get("url", ""), "length": r.get("length")})
    return {"installed": True, "found": found[:200]}


async def web_fingerprint(target: str) -> dict:
    """One GET + TLS handshake + header/WAF analysis + httpx tech-detect → a compact
    fingerprint (server, technologies, login_panel, waf, tls, security headers). Read-only,
    best-effort — the same signals the funnel's Fingerprint stage gathers, standalone."""
    from src.osint.active_probe import analyze_security_headers, tls_inspect
    from src.osint.active_funnel.tech_detect import httpx_technologies
    from src.webscan.waf import match_signatures
    url = target if target.startswith("http") else f"https://{target.rstrip('/')}"
    host = _host_of(url)
    out: dict = {}
    try:
        async with http_client.async_client(verify=False, follow_redirects=True) as client:
            r = await client.get(url, timeout=_TIMEOUT)
            headers = {k.lower(): v for k, v in r.headers.items()}
            body = r.text[:8000]
            out["http_status"] = r.status_code
            out["server"] = headers.get("server") or headers.get("x-powered-by") or ""
            out["login_panel"] = 'type="password"' in body.lower() or "/login" in str(r.url).lower()
            out["waf"] = match_signatures(headers, body)
            try:
                cookies = r.headers.get_list("set-cookie")
            except Exception:
                cookies = []
            out["security"] = analyze_security_headers(headers, cookies)
    except Exception as exc:
        out["error"] = str(exc)[:120]
    try:
        out["tls"] = await tls_inspect(host)
    except Exception:
        pass
    try:
        techs = await httpx_technologies(url)
        if techs:
            out["technologies"] = techs
    except Exception:
        pass
    return out


_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}")
_HREF_RE = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.IGNORECASE
)
# Hosts that signal a social/contact presence worth pivoting on.
_SOCIAL_HOSTS = (
    "twitter.com", "x.com", "facebook.com", "linkedin.com", "instagram.com",
    "github.com", "gitlab.com", "youtube.com", "t.me", "telegram.me",
    "mastodon.social", "bsky.app", "tiktok.com", "discord.gg", "medium.com",
)
# File extensions that produce false-positive "emails" (e.g. sprite@2x.png).
_EMAIL_NOISE = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js")


async def content_harvest(target: str, throttle: "HostThrottle | None" = None) -> dict:
    """Fetch the target's homepage and extract operator-useful artifacts: exposed
    email addresses, social/contact links, and the page generator (CMS/framework).
    One read-only GET — the page is already public."""
    base = target.rstrip("/")
    if not base.startswith("http"):
        base = f"https://{base}"
    target_host = _host_of(target)

    async with http_client.async_client(verify=False) as client:
        try:
            r = await _throttled_get(client, base, throttle, target_host,
                                     follow_redirects=True, timeout=_TIMEOUT)
            html = r.text
            final_url = str(r.url)
        except Exception as exc:
            return {"emails": [], "social": [], "generator": "", "error": str(exc)[:120]}

    # A JS/anti-bot interstitial isn't the real page — flag it so the operator reaches for
    # the browser (gowitness) path instead of harvesting the challenge page's markup.
    if http_client.is_challenge_response(r.status_code, r.headers, html):
        return {"url": final_url, "emails": [], "social": [], "generator": "", "challenged": True,
                "note": "Behind a JS/anti-bot challenge (Cloudflare/DataDome) — use the browser (gowitness) path."}

    # Don't harvest a host outside the target's own domain (redirect drift).
    if not host_in_scope(target_host, _host_of(final_url)):
        return {"url": final_url, "emails": [], "social": [], "generator": "",
                "off_scope_redirect": _host_of(final_url)}

    emails = sorted({
        e for e in _EMAIL_RE.findall(html)
        if not e.lower().endswith(_EMAIL_NOISE)
    })[:40]

    social: list[str] = []
    seen_social: set[str] = set()
    for href in _HREF_RE.findall(html):
        low = href.lower()
        host_part = low.split("//")[-1]
        if any(h in host_part for h in _SOCIAL_HOSTS) and href not in seen_social:
            seen_social.add(href)
            social.append(href)
        if len(social) >= 30:
            break

    gen_m = _GENERATOR_RE.search(html)
    return {
        "url": final_url,
        "emails": emails,
        "social": social,
        "generator": gen_m.group(1).strip()[:120] if gen_m else "",
    }


def _svc_label(s: dict) -> str:
    """Human 'product version (extrainfo)' banner from an nmap service dict."""
    parts = [s.get("product", ""), s.get("version", "")]
    label = " ".join(p for p in parts if p).strip()
    extra = s.get("extrainfo", "")
    if extra:
        label = f"{label} ({extra})" if label else f"({extra})"
    return label or s.get("service", "")


async def port_scan(target: str) -> dict:
    host = _host_of(target)

    # Prefer nmap -sV for real service/version detection; fall back to the
    # pure-Python connect scan + banner grab when nmap is unavailable or errors.
    services = await nmap_service_scan(host, _COMMON_PORTS)
    if services is not None:
        open_ports = [
            {"port": s["port"], "banner": _svc_label(s), "service": s["service"],
             "product": s["product"], "version": s["version"], "cpe": s["cpe"]}
            for s in services if s["state"] == "open"
        ]
        open_ports.sort(key=lambda p: p["port"])
        return {"open_ports": open_ports, "scanned": len(_COMMON_PORTS), "method": "nmap"}

    async def _check(port: int) -> tuple[int, bool, str]:
        loop = asyncio.get_event_loop()
        try:
            await asyncio.wait_for(
                loop.run_in_executor(None, _tcp_connect, host, port),
                timeout=2.0,
            )
            banner = await asyncio.wait_for(
                loop.run_in_executor(None, _grab_banner, host, port),
                timeout=2.0,
            )
            return port, True, banner
        except Exception:
            return port, False, ""

    results = await asyncio.gather(*[_check(p) for p in _COMMON_PORTS])
    open_ports = [{"port": p, "banner": b} for p, open_, b in results if open_]
    return {"open_ports": open_ports, "scanned": len(_COMMON_PORTS), "method": "tcp-connect"}


def _tcp_connect(host: str, port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect((host, port))
    finally:
        s.close()


def _grab_banner(host: str, port: int) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((host, port))
        s.send(b"\r\n")
        data = s.recv(256)
        s.close()
        return data.decode(errors="replace").strip()[:80]
    except Exception:
        return ""


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}

# Template selection for the active nuclei run. We select by TAG rather than a
# severity floor: nuclei ANDs -tags with -severity, so a `-severity medium+` filter
# silently dropped the info/low exposure, misconfig, default-login and takeover
# templates that are the highest-signal, lowest-false-positive checks. Version-based
# CVE discovery is handled separately by cve_correlate(); `cve` stays here to also
# catch vulns on services that don't advertise a version in their headers. `tech` is
# deliberately excluded — it floods info-level tech-detection findings we already get
# from header fingerprinting.
_NUCLEI_TAGS = "exposure,misconfig,default-login,takeover,cve"

# Detected-tech → extra nuclei tags, so each host is scanned with templates that actually
# apply to its stack instead of a fixed blast at everything (fewer requests, less noise,
# fewer false positives). Keys are matched case-insensitively as substrings of the host's
# technologies + server banner; the baseline tags above ALWAYS run on top of these.
_TECH_TAG_MAP: dict[str, tuple[str, ...]] = {
    "wordpress": ("wordpress", "wp-plugin", "wp-theme"), "joomla": ("joomla",),
    "drupal": ("drupal",), "magento": ("magento",), "confluence": ("confluence", "atlassian"),
    "jira": ("jira", "atlassian"), "bitbucket": ("atlassian",), "gitlab": ("gitlab",),
    "jenkins": ("jenkins",), "grafana": ("grafana",), "kibana": ("kibana",),
    "tomcat": ("tomcat", "apache"), "weblogic": ("weblogic", "oracle"),
    "websphere": ("websphere",), "jboss": ("jboss",), "spring": ("spring",),
    "struts": ("struts", "apache"), "laravel": ("laravel",), "django": ("django",),
    "phpmyadmin": ("phpmyadmin",), "iis": ("iis",), "asp.net": ("aspx", "iis"),
    "sharepoint": ("sharepoint",), "exchange": ("exchange", "owa"), "outlook": ("owa", "exchange"),
    "citrix": ("citrix",), "fortinet": ("fortinet", "fortigate"), "fortigate": ("fortinet", "fortigate"),
    "pulse": ("pulsesecure", "ivanti"), "ivanti": ("ivanti",), "vmware": ("vmware",),
    "gitea": ("gitea",), "cisco": ("cisco",), "f5": ("f5", "bigip"), "big-ip": ("f5", "bigip"),
    "zimbra": ("zimbra",), "coldfusion": ("coldfusion", "adobe"), "solr": ("solr",),
    "elasticsearch": ("elastic",), "moveit": ("moveit",),
    "apache": ("apache",), "nginx": ("nginx",), "php": ("php",),
}


def tech_to_nuclei_tags(technologies, server: str = "") -> list[str]:
    """Map a host's detected technologies + server banner to the nuclei tags worth running
    against that specific stack. Order-preserving, de-duped; empty when nothing matches."""
    hay = " ".join(str(t) for t in (technologies or [])).lower() + " " + (server or "").lower()
    tags: list[str] = []
    for key, extra in _TECH_TAG_MAP.items():
        if key.strip() in hay:
            for t in extra:
                if t not in tags:
                    tags.append(t)
    return tags


async def nuclei_scan(target: str, *, technologies=None, server: str = "") -> dict:
    """Run Nuclei against the target's web endpoints (exposure/misconfig/default-login/
    takeover/cve templates) and parse its JSONL output into structured findings. When the
    host's technologies are known, add stack-specific tags (WordPress→wordpress, etc.) so the
    scan is surgical rather than a fixed blast.

    Active and best-effort: if Nuclei (or its templates) isn't installed it returns
    a status note rather than failing the scan."""
    binary = shutil.which("nuclei")
    if not binary:
        return {"installed": False, "findings": [], "count": 0}
    host = target.split("//")[-1].split("/")[0].split(":")[0].strip()
    if not host:
        return {"installed": True, "findings": [], "count": 0, "error": "no host"}

    tags = _NUCLEI_TAGS
    extra = tech_to_nuclei_tags(technologies, server)
    if extra:
        tags = _NUCLEI_TAGS + "," + ",".join(extra)
    cmd = [binary, "-u", f"https://{host}", "-u", f"http://{host}",
           "-jsonl", "-silent", "-disable-update-check", "-no-color",
           "-tags", tags,
           # Present a real rotating browser UA (from the shared repository) instead of
           # nuclei's default "Nuclei - …" UA, which is an instant bot tell.
           "-H", f"User-Agent: {http_client.random_user_agent()}",
           "-timeout", "8", "-retries", "1", "-rate-limit", "60"]
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout=180)
    except asyncio.TimeoutError:
        if proc:
            try:
                proc.kill()
            except Exception:
                pass
        return {"installed": True, "findings": [], "count": 0, "error": "nuclei timed out"}
    except Exception as exc:
        return {"installed": True, "findings": [], "count": 0, "error": str(exc)[:120]}

    findings: list[dict] = []
    for line in out.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        info = j.get("info") or {}
        findings.append({
            "template": j.get("template-id") or j.get("templateID") or "",
            "name": info.get("name", ""),
            "severity": str(info.get("severity") or "info").lower(),
            "tags": info.get("tags") or [],
            "matched_at": j.get("matched-at") or j.get("host", ""),
        })

    if not findings:
        errtext = err.decode("utf-8", "replace").lower()
        if "no templates" in errtext or "could not find" in errtext or "templates directory" in errtext:
            return {"installed": True, "findings": [], "count": 0,
                    "error": "nuclei templates missing — run: nuclei -update-templates"}

    findings.sort(key=lambda f: _SEV_ORDER.get(f["severity"], 5))
    sev_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    return {"installed": True, "findings": findings[:300], "count": len(findings),
            "severity_counts": sev_counts}


async def cve_correlate(target: str, *, source: str = "nvd") -> dict:
    """Fingerprint the target's Server/X-Powered-By version strings and look up REAL
    CVEs for each product/version via the CVE source (online → searchsploit fallback).

    Read-only: one GET plus CVE-source queries. Returns
    {products:[{product, version, source, cves:[...]}], count, source[, error/note]}."""
    base = target if target.startswith("http") else f"https://{target.rstrip('/')}"
    async with http_client.async_client(verify=False) as client:
        try:
            r = await client.get(base, follow_redirects=True, timeout=_TIMEOUT)
            server = r.headers.get("server", "")
            powered = r.headers.get("x-powered-by", "")
        except Exception as exc:
            return {"products": [], "count": 0, "source": source, "error": str(exc)[:120]}

    products = _fingerprint_products(server, powered)
    if not products:
        return {"products": [], "count": 0, "source": source,
                "note": "no versioned product advertised in Server/X-Powered-By"}

    out: list[dict] = []
    total = 0
    for name, ver in products[:6]:
        res = await lookup_cves(name, ver, source=source)
        cves = res.get("cves") or []
        total += len(cves)
        out.append({"product": name, "version": ver,
                    "source": res.get("source"), "cves": cves})
    return {"products": out, "count": total, "source": source}


async def run_active(target: str) -> AsyncIterator[dict]:
    """Yield finding dicts as each active check completes."""
    # One shared per-host throttle across all the HTTP checks so their combined
    # concurrent bursts present a quieter, paced signature to the target/WAF.
    throttle = HostThrottle(min_gap=0.4, jitter_hi=0.6)
    checks = [
        ("http_probe", http_probe(target, throttle)),
        ("common_paths", common_paths(target, throttle)),
        ("content_harvest", content_harvest(target, throttle)),
        ("port_scan", port_scan(target)),
        ("tls", tls_inspect(_host_of(target))),
        ("nuclei", nuclei_scan(target)),
        ("cve_correlate", cve_correlate(target)),
    ]

    tasks = {name: asyncio.create_task(coro) for name, coro in checks}

    for name, task in tasks.items():
        try:
            result = await task
            yield {"check": name, "status": "ok", "data": result}
        except Exception as exc:
            yield {"check": name, "status": "error", "data": {"error": str(exc)}}
