"""Passive OSINT checks — no direct connection to target.

All data is gathered from third-party APIs (crt.sh, hackertarget) and public DNS.
These checks leave no footprint on the target.
"""
from __future__ import annotations

import asyncio
import logging
from typing import AsyncIterator

# Primitives run_passive uses directly.
from ._common import (
    _IPV4_RE,
    _api_key,
    _host_of,
    _looks_like_phone,
    _resolve_ip_async,
)
# Public API: the passive checks, re-exported from the feature submodules so
# this package stays the stable import surface. run_passive orchestrates them;
# external callers and tests import them from src.osint.passive.
from .cloud_enum import cloud_enum_scan, s3scanner_scan
from .dns_intel import (
    _build_dns_graph,
    cert_transparency,
    dns_records,
    mail_auth,
    subdomains,
    whois_lookup,
    zone_transfer,
)
from .ip_intel import (
    abuseipdb_host,
    asn_lookup,
    censys_host,
    reverse_ip,
    shodan_host,
)
from .rdap import rdap_lookup, reverse_whois
from .subdomain_tools import (
    amass_scan,
    dnsrecon_scan,
    dnstwist_scan,
    subfinder_scan,
    sublist3r_scan,
    theharvester,
)
from .web_intel import (
    _emails_from_collected,
    darkweb_search,
    github_osint,
    msftrecon,
    otx_urls,
    phone_lookup,
    wayback_urls,
)

# Re-exported for external callers / tests only (not referenced in this module).
# The redundant `X as X` form marks these as intentional public re-exports.
from ._common import _TIMEOUT as _TIMEOUT
from ._common import _dns_call as _dns_call
from ._common import _doh as _doh
from ._common import _get_dns_executor as _get_dns_executor
from .cloud_enum import _cloud_enum_keyword as _cloud_enum_keyword
from .cloud_enum import _cloud_enum_parse as _cloud_enum_parse
from .cloud_enum import _s3_candidates as _s3_candidates
from .dns_intel import _CT_TIMEOUT as _CT_TIMEOUT
from .dns_intel import _ct_certspotter as _ct_certspotter
from .dns_intel import _ct_crtsh as _ct_crtsh
from .ip_intel import _asn_for_ip as _asn_for_ip
from .ip_intel import _extract_shodan_host as _extract_shodan_host
from .ip_intel import _ptr_lookup as _ptr_lookup
from .ip_intel import internetdb_host as internetdb_host
from .subdomain_tools import _TH_SOURCES_CACHE as _TH_SOURCES_CACHE
from .subdomain_tools import _read_amass_db as _read_amass_db
from .subdomain_tools import _supported_th_sources as _supported_th_sources
from .web_intel import _TRUFFLEHOG_MAX_REPOS as _TRUFFLEHOG_MAX_REPOS
from .web_intel import _trufflehog_repos as _trufflehog_repos

log = logging.getLogger(__name__)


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
