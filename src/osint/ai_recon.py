"""AI-driven OSINT recon — two-phase approach:

Phase 1: Direct free OSINT APIs (AlienVault OTX, Anubis, RapidDNS, URLScan.io,
GitHub code search) — reliable, no LLM needed, no search engine needed.

Phase 2: LLM-augmented web search — generates targeted queries, fetches top
result pages for full-text analysis, extracts structured findings.

Runs as a check inside the passive OSINT pipeline (toggleable). Never contacts
the target directly — all queries go through public APIs and search engines.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
from typing import Any
from urllib.parse import quote_plus

import httpx

from src.osint.http_client import browser_headers
from src.llm.provider import get_chat_model
from src.osint.web_research import web_search, _serpapi_key

log = logging.getLogger(__name__)

_HOSTNAME_RE = re.compile(r"^(?!-)[a-z0-9-]+(\.[a-z0-9-]+)+$", re.I)
_EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_TIMEOUT = httpx.Timeout(20.0)


def _derive_company(domain: str, company_name: str = "") -> str:
    """The org's human-readable name for people/job-board searches. Prefer an
    explicit name; else fall back to the domain label before the TLD (e.g.
    'acme-corp.com' → 'acme-corp'). LinkedIn/Indeed index the brand name, not
    the domain, so a good value here is what makes the people path work."""
    name = (company_name or "").strip()
    if name:
        return name
    host = domain.strip().lower().rstrip(".")
    parts = host.split(".")
    return parts[-2] if len(parts) >= 2 else host


# ── Phase 1: Direct OSINT APIs ──────────────────────────────────────────────

async def _otx_passive_dns(domain: str) -> list[str]:
    """AlienVault OTX passive DNS — free, no key required."""
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(url, headers={"Accept": "application/json"})
            r.raise_for_status()
        subs = set()
        for rec in r.json().get("passive_dns", []):
            host = str(rec.get("hostname", "")).strip().lower().rstrip(".")
            if host and host != domain and host.endswith("." + domain):
                subs.add(host)
        log.info("AI-Recon OTX: %d subdomains for %s", len(subs), domain)
        return list(subs)
    except Exception as exc:
        log.info("AI-Recon OTX failed: %s", exc)
        return []


async def _anubis_subdomains(domain: str) -> list[str]:
    """Anubis subdomain DB — free, no key, returns JSON array."""
    url = f"https://jldc.me/anubis/subdomains/{domain}"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(url)
            r.raise_for_status()
        raw = r.json()
        if not isinstance(raw, list):
            return []
        subs = set()
        for host in raw:
            host = str(host).strip().lower().rstrip(".")
            if host and _HOSTNAME_RE.match(host) and host.endswith("." + domain):
                subs.add(host)
        log.info("AI-Recon Anubis: %d subdomains for %s", len(subs), domain)
        return list(subs)
    except Exception as exc:
        log.info("AI-Recon Anubis failed: %s", exc)
        return []


async def _rapiddns_subdomains(domain: str) -> list[str]:
    """RapidDNS scrape — free, no key, returns HTML table."""
    url = f"https://rapiddns.io/subdomain/{domain}?full=1"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=True) as c:
            r = await c.get(url, headers=browser_headers())
            r.raise_for_status()
        subs = set()
        for m in re.finditer(r'<td>([a-z0-9._-]+\.' + re.escape(domain) + r')</td>', r.text, re.I):
            host = m.group(1).strip().lower().rstrip(".")
            if _HOSTNAME_RE.match(host):
                subs.add(host)
        log.info("AI-Recon RapidDNS: %d subdomains for %s", len(subs), domain)
        return list(subs)
    except Exception as exc:
        log.info("AI-Recon RapidDNS failed: %s", exc)
        return []


async def _urlscan_search(domain: str) -> dict:
    """URLScan.io search — free, no key, 100 results. Returns subs + tech."""
    url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as c:
            r = await c.get(url, headers={"Accept": "application/json"})
            r.raise_for_status()
        data = r.json()
        subs = set()
        tech = set()
        for result in data.get("results", []):
            page = result.get("page", {})
            host = str(page.get("domain", "")).strip().lower()
            if host and host.endswith("." + domain):
                subs.add(host)
            server = page.get("server", "")
            if server:
                tech.add(server)
            for t in (result.get("_meta", {}).get("processors", {}).get("wappa", {}).get("data", []) or []):
                name = t.get("app", "")
                if name:
                    tech.add(name)
        log.info("AI-Recon URLScan: %d subs, %d tech for %s", len(subs), len(tech), domain)
        return {"subdomains": list(subs), "tech_stack": list(tech)}
    except Exception as exc:
        log.info("AI-Recon URLScan failed: %s", exc)
        return {"subdomains": [], "tech_stack": []}


async def _github_code_search(domain: str) -> dict:
    """GitHub code search (web scrape) — find leaked configs, emails, subdomains."""
    queries = [
        f'"{domain}" filename:.env',
        f'"{domain}" filename:config',
        f'"{domain}" password OR secret OR api_key',
    ]
    subs = set()
    emails = set()
    creds: list[dict] = []
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=True) as c:
            for q in queries:
                url = f"https://github.com/search?q={quote_plus(q)}&type=code"
                try:
                    r = await c.get(url, headers=browser_headers())
                    if r.status_code == 429:
                        log.info("AI-Recon GitHub: rate-limited, stopping")
                        break
                    if r.status_code != 200:
                        continue
                    text = r.text
                    for m in _EMAIL_RE.finditer(text):
                        email = m.group(0).lower()
                        if domain in email:
                            emails.add(email)
                    for m in re.finditer(
                        r'([a-z0-9_-]+\.' + re.escape(domain) + r')', text, re.I
                    ):
                        host = m.group(1).lower()
                        if _HOSTNAME_RE.match(host):
                            subs.add(host)
                    if "password" in q or "secret" in q:
                        snippets = re.findall(r'<td class="blob-code[^"]*">(.*?)</td>', text, re.S)
                        for snip in snippets[:5]:
                            clean = re.sub(r'<[^>]+>', '', snip).strip()
                            if any(k in clean.lower() for k in ("password", "secret", "api_key", "token")):
                                creds.append({"type": "code_leak", "detail": clean[:120], "url": "github.com"})
                    await asyncio.sleep(2)
                except Exception:
                    continue
    except Exception as exc:
        log.info("AI-Recon GitHub failed: %s", exc)
    log.info("AI-Recon GitHub: %d subs, %d emails, %d creds for %s",
             len(subs), len(emails), len(creds), domain)
    return {"subdomains": list(subs), "emails": list(emails), "credentials": creds}


async def _run_api_sources(domain: str) -> dict:
    """Run all free API sources concurrently. Returns merged findings."""
    otx, anubis, rapid, uscan, github = await asyncio.gather(
        _otx_passive_dns(domain),
        _anubis_subdomains(domain),
        _rapiddns_subdomains(domain),
        _urlscan_search(domain),
        _github_code_search(domain),
        return_exceptions=True,
    )
    all_subs: set[str] = set()
    all_emails: set[str] = set()
    all_creds: list[dict] = []
    all_tech: set[str] = set()
    api_count = 0

    for src in (otx, anubis, rapid):
        if isinstance(src, list):
            all_subs.update(src)
            api_count += 1
    if isinstance(uscan, dict):
        all_subs.update(uscan.get("subdomains", []))
        all_tech.update(uscan.get("tech_stack", []))
        api_count += 1
    if isinstance(github, dict):
        all_subs.update(github.get("subdomains", []))
        all_emails.update(github.get("emails", []))
        all_creds.extend(github.get("credentials", []))
        api_count += 1

    log.info("AI-Recon APIs: %d sources responded, %d total subs, %d emails",
             api_count, len(all_subs), len(all_emails))
    return {
        "subdomains": all_subs,
        "emails": all_emails,
        "credentials": all_creds,
        "tech_stack": all_tech,
        "api_sources_ok": api_count,
    }


# ── Phase 2: LLM-Augmented Web Search ───────────────────────────────────────

_QUERY_GEN_PROMPT = """You are an OSINT specialist doing authorized recon on {domain}.

The organization operating this domain is (best guess) "{company}". Its real brand/legal
name — which LinkedIn, job boards, and news sites index — is what to search people by,
NOT the domain. Refine "{company}" if you can tell it's wrong.

Generate 8 search engine queries across 3 categories. The search engine is {engine}.
{engine_note}

Categories:
1. SUBDOMAINS (2 queries): find subdomains, dev/staging envs, cloud assets — search the DOMAIN {domain}
2. CREDENTIALS (2 queries): leaked API keys, passwords, .env files on Pastebin/GitHub — search the DOMAIN {domain}
3. PEOPLE & ORG (4 queries): employees, titles, org structure, email-address format, and
   tech stack. Search by the COMPANY NAME "{company}", NOT the domain. Use sources like
   LinkedIn (site:linkedin.com/in "{company}"), job boards (site:indeed.com OR
   site:greenhouse.io OR site:lever.co "{company}"), and company-profile/news sites.
   Devote one of these four to the email-address format/pattern (e.g. first.last@{domain}).

Output one JSON array. Each element: {{"query": "...", "category": "subdomains|credentials|people"}}
No markdown fences, no explanation."""

_ENGINE_NOTES = {
    "duckduckgo": "DuckDuckGo supports: site: intitle: inurl: filetype: — but NOT intext: or OR grouping with parentheses. Keep queries simple.",
    "serpapi": "Google supports all operators: site: inurl: intext: filetype: OR AND \"exact phrases\" parentheses.",
}

_EXTRACT_PROMPT = """You are an OSINT analyst. Extract intelligence from these search results + page content about {domain}.

Query: {query}
Category: {category}

Search results and page excerpts:
{results}

Extract ALL plausible findings into this JSON:
{{
  "subdomains": ["host.{domain}", ...],
  "emails": ["user@{domain}", ...],
  "people": [{{"name": "...", "role": "...", "department": "...", "location": "...", "profile_url": "...", "email": "...", "source": "..."}}],
  "credentials": [{{"type": "api_key|password|config|token", "detail": "...", "url": "..."}}],
  "infrastructure": [{{"type": "cloud|cdn|server|ip_range", "detail": "...", "url": "..."}}],
  "tech_stack": ["technology", ...]
}}

For PEOPLE: capture full name, job title/role, department and location if shown, and the
LinkedIn/profile URL in profile_url. If you can infer the org's email pattern (e.g.
first.last@{domain}) and a person's email isn't published, construct their likely address
and append " (?)" to it; leave email "" if you cannot. Put where you found them in source.
Include anything plausible — mark uncertain items with (?).
Extract subdomains, IPs, emails, and tech stack even from page content.
Return {{}} only if truly nothing is relevant. No markdown fences."""


def _loads_first_json(raw: str) -> Any:
    """Parse the first JSON value out of an LLM reply, tolerating markdown fences and
    any prose the model appends after the closing brace — the classic json.loads
    'Extra data' failure. raw_decode() parses one value and ignores trailing text."""
    s = re.sub(r"^```(?:json)?\s*", "", raw.strip())
    s = re.sub(r"\s*```\s*$", "", s)
    start = next((i for i, c in enumerate(s) if c in "{["), -1)
    if start == -1:
        raise ValueError("no JSON object in reply")
    obj, _ = json.JSONDecoder().raw_decode(s[start:])
    return obj


def _generate_queries(model: Any, domain: str, engine: str,
                      company_name: str = "") -> list[dict]:
    from langchain_core.messages import HumanMessage
    company = _derive_company(domain, company_name)
    try:
        resp = model.invoke([HumanMessage(content=_QUERY_GEN_PROMPT.format(
            domain=domain, engine=engine, company=company,
            engine_note=_ENGINE_NOTES.get(engine, ""),
        ))])
        queries = _loads_first_json(resp.content)
        if isinstance(queries, list):
            return queries[:12]
    except Exception as exc:
        log.warning("AI-Recon query gen failed: %s", exc)
    return []


def _host_is_public(host: str) -> bool:
    """True only if EVERY resolved address for `host` is a public/global IP. Blocks
    private, loopback, link-local (incl. cloud metadata 169.254.169.254), reserved and
    multicast targets — the SSRF surface for a server-side fetch. (Audit L3.)"""
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        try:
            addr = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified):
            return False
    return True


def _fetch_page(url: str, max_chars: int = 4000) -> str:
    """Fetch a URL and return readable text. Redirects are followed manually so each hop's
    host is re-validated as public — a benign link can't 30x-redirect us into internal
    infrastructure (cloud metadata / localhost admin). See audit L3."""
    try:
        cur = url
        r = None
        for _ in range(5):                     # bounded redirect chain, host-checked per hop
            if not _host_is_public(httpx.URL(cur).host):
                return ""
            r = httpx.get(cur, headers=browser_headers(), timeout=_TIMEOUT,
                          follow_redirects=False)
            if r.is_redirect and r.headers.get("location"):
                cur = str(httpx.URL(cur).join(r.headers["location"]))
                continue
            break
        if r is None:
            return ""
        r.raise_for_status()
        ctype = r.headers.get("content-type", "").lower()
        if "html" not in ctype and "text" not in ctype:
            return ""
        body = r.text
        body = re.sub(r"(?is)<(script|style|noscript|svg|head|nav|footer)[^>]*>.*?</\1>", " ", body)
        text = re.sub(r"(?s)<[^>]+>", " ", body)
        return re.sub(r"\s+", " ", text).strip()[:max_chars]
    except Exception:
        return ""


def _extract_findings(model: Any, domain: str, query: str, category: str, results_text: str) -> dict:
    from langchain_core.messages import HumanMessage
    try:
        resp = model.invoke([HumanMessage(content=_EXTRACT_PROMPT.format(
            domain=domain, query=query, category=category, results=results_text,
        ))])
        return _loads_first_json(resp.content)
    except Exception as exc:
        log.warning("AI-Recon extraction failed for '%s': %s", query[:50], exc)
        return {}


async def _run_llm_search(domain: str, use_serpapi: bool, company_name: str = "") -> dict:
    """Phase 2: LLM-generated queries → search → page fetch → extraction."""
    has_serpapi = bool(_serpapi_key()) and use_serpapi
    engine = "serpapi" if has_serpapi else "duckduckgo"

    all_subs: set[str] = set()
    all_emails: set[str] = set()
    all_people: list[dict] = []
    all_creds: list[dict] = []
    all_infra: list[dict] = []
    all_tech: set[str] = set()
    people_seen: set[str] = set()
    queries_run = 0

    try:
        model = get_chat_model()
    except Exception as exc:
        log.warning("AI-Recon: no LLM — skipping search phase: %s", exc)
        return {"engine": engine, "queries_run": 0, "llm_error": str(exc)}

    queries = await asyncio.to_thread(_generate_queries, model, domain, engine, company_name)
    if not queries:
        log.warning("AI-Recon: query generation returned empty")
        return {"engine": engine, "queries_run": 0, "llm_error": "query gen empty"}

    for q in queries:
        query_str = q.get("query", "")
        category = q.get("category", "subdomains")
        if not query_str:
            continue

        search_results = await asyncio.to_thread(web_search, query_str, 8 if has_serpapi else 6)
        queries_run += 1

        if not search_results:
            log.info("AI-Recon: no search results for '%s'", query_str[:50])
            continue

        # Fetch top 3 page contents for richer data
        page_texts: list[str] = []
        for sr in search_results[:3]:
            link = sr.get("link", "")
            if link:
                text = await asyncio.to_thread(_fetch_page, link, 4000)
                if text:
                    page_texts.append(f"[PAGE: {link}]\n{text[:3000]}")

        results_text_parts = []
        for sr in search_results:
            results_text_parts.append(
                f"- {sr.get('title', '')} | {sr.get('link', '')} | {sr.get('snippet', '')}"
            )
        if page_texts:
            results_text_parts.append("\n--- Fetched page content ---")
            results_text_parts.extend(page_texts)

        results_text = "\n".join(results_text_parts)

        extracted = await asyncio.to_thread(
            _extract_findings, model, domain, query_str, category, results_text,
        )

        for host in extracted.get("subdomains", []):
            host = str(host).strip().lower().rstrip(".")
            if _HOSTNAME_RE.match(host) and (host == domain or host.endswith("." + domain)):
                all_subs.add(host)

        for email in extracted.get("emails", []):
            email = str(email).strip().lower()
            if "@" in email:
                all_emails.add(email)

        for person in extracted.get("people", []):
            name = str(person.get("name", "")).strip()
            if name and name not in people_seen:
                people_seen.add(name)
                all_people.append(person)

        for cred in extracted.get("credentials", []):
            if cred.get("detail"):
                all_creds.append(cred)

        for infra in extracted.get("infrastructure", []):
            if infra.get("detail"):
                all_infra.append(infra)

        for tech in extracted.get("tech_stack", []):
            if tech:
                all_tech.add(str(tech).strip())

    return {
        "engine": engine,
        "queries_run": queries_run,
        "subdomains": all_subs,
        "emails": all_emails,
        "people": all_people[:50],
        "credentials": all_creds[:30],
        "infrastructure": all_infra[:30],
        "tech_stack": all_tech,
    }


# ── Main entry ───────────────────────────────────────────────────────────────


async def ai_recon(domain: str, use_serpapi: bool = True, company_name: str = "") -> dict:
    """Run AI-driven OSINT recon — Phase 1 (APIs) + Phase 2 (LLM search).

    Always returns results even if the LLM or search engines fail, because
    Phase 1 queries free OSINT APIs directly.

    `company_name` drives the people/org search queries (LinkedIn, job boards). When
    blank it's derived from the domain label; supplying the real brand name greatly
    improves people intel, which the domain alone can't.
    """
    result: dict[str, Any] = {
        "subdomains": [],
        "emails": [],
        "people": [],
        "credentials": [],
        "infrastructure": [],
        "tech_stack": [],
        "queries_run": 0,
        "search_engine": "",
        "api_sources_ok": 0,
    }

    # Run both phases concurrently
    api_res, llm_res = await asyncio.gather(
        _run_api_sources(domain),
        _run_llm_search(domain, use_serpapi, company_name),
        return_exceptions=True,
    )

    all_subs: set[str] = set()
    all_emails: set[str] = set()
    all_people: list[dict] = []
    all_creds: list[dict] = []
    all_infra: list[dict] = []
    all_tech: set[str] = set()
    people_seen: set[str] = set()

    # Merge Phase 1
    if isinstance(api_res, dict):
        all_subs.update(api_res.get("subdomains", set()))
        all_emails.update(api_res.get("emails", set()))
        all_creds.extend(api_res.get("credentials", []))
        all_tech.update(api_res.get("tech_stack", set()))
        result["api_sources_ok"] = api_res.get("api_sources_ok", 0)
    else:
        log.warning("AI-Recon Phase 1 (APIs) failed: %s", api_res)

    # Merge Phase 2
    if isinstance(llm_res, dict):
        all_subs.update(llm_res.get("subdomains", set()))
        all_emails.update(llm_res.get("emails", set()))
        all_tech.update(llm_res.get("tech_stack", set()))
        all_infra.extend(llm_res.get("infrastructure", []))
        for p in llm_res.get("people", []):
            name = str(p.get("name", "")).strip()
            if name and name not in people_seen:
                people_seen.add(name)
                all_people.append(p)
        for c in llm_res.get("credentials", []):
            if c.get("detail"):
                all_creds.append(c)
        result["queries_run"] = llm_res.get("queries_run", 0)
        result["search_engine"] = llm_res.get("engine", "")
        if llm_res.get("llm_error"):
            result["llm_note"] = llm_res["llm_error"]
    else:
        log.warning("AI-Recon Phase 2 (LLM) failed: %s", llm_res)

    # Filter subdomains
    valid_subs: set[str] = set()
    for h in all_subs:
        h = str(h).strip().lower().rstrip(".")
        if _HOSTNAME_RE.match(h) and (h == domain or h.endswith("." + domain)):
            valid_subs.add(h)

    result["subdomains"] = [{"host": h, "ip": ""} for h in sorted(valid_subs)]
    result["emails"] = sorted(all_emails)
    result["people"] = all_people[:50]
    result["credentials"] = all_creds[:30]
    result["infrastructure"] = all_infra[:30]
    result["tech_stack"] = sorted(all_tech)
    result["count"] = len(valid_subs)

    log.info(
        "AI-Recon complete for %s: %d subs, %d emails, %d people, %d creds, "
        "%d infra, %d tech (%d API sources, %d search queries)",
        domain, len(valid_subs), len(result["emails"]), len(all_people),
        len(all_creds), len(all_infra), len(result["tech_stack"]),
        result["api_sources_ok"], result["queries_run"],
    )
    return result
