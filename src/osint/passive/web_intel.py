"""Web-history, people and misc third-party intel (passive).

Archived-URL mining (Wayback), phone validation (Numverify), dark-web mention
search (Ahmia clearnet index), GitHub org/code recon + TruffleHog secret
scanning, Microsoft/Entra tenant recon (msftrecon), and OTX URL intel. Every
check queries a third party about the target — it never touches the target's
own infrastructure.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import urllib.parse

import httpx

from src.osint import audit_exec, http_client

from ._common import _IPV4_RE, _TIMEOUT, _api_key, _host_of

log = logging.getLogger(__name__)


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
            audit_exec.count_call("wayback")   # passive API budget (recon run caps)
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


async def phone_lookup(target: str) -> dict:
    """Numverify phone validation: validity, country, carrier, line type."""
    from src.config import get_config
    key = _api_key("numverify_api_key", get_config().osint.numverify_api_key_env)
    if not key:
        return {"configured": False}
    number = re.sub(r"[\s().-]", "", (target or "").strip())
    try:
        async with httpx.AsyncClient() as client:
            audit_exec.count_call("numverify")   # passive API budget (recon run caps)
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
            audit_exec.count_call("ahmia")   # passive API budget (recon run caps)
            home = await client.get("https://ahmia.fi/")
            token = dict(_HIDDEN_INPUT_RE.findall(home.text))
            audit_exec.count_call("ahmia")   # passive API budget (recon run caps)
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
                audit_exec.count_call("github")   # passive API budget (recon run caps)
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
            audit_exec.count_call("microsoft-login")   # passive API budget (recon run caps)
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
                audit_exec.count_call("microsoft-login")   # passive API budget (recon run caps)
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
            audit_exec.count_call("otx")   # passive API budget (recon run caps)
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


