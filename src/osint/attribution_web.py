"""Passive web access for the AI attribution judge.

The ownership-attribution skill (src/osint/skills/ownership-attribution/SKILL.md) is an
AGENT that looks organizations up on the live internet — DNS-over-HTTPS, registry RDAP,
Certificate Transparency, IP/ASN intel, WHOIS mirrors — and correlates the answers. This
module is the ONLY door it gets to that internet, and it is deliberately narrow:

  * ALLOWLIST — a fetch is permitted only to a curated set of passive intel / registry
    hosts (`_ALLOWED_APEXES`). Anything else is refused. Allow-list, not deny-list, so a
    new endpoint is a conscious addition, never an accident.
  * TARGET BLOCK — a fetch is refused if its HOST is (or is under) a candidate/seed domain
    the judge is investigating. The judge must never connect to the target itself; it only
    ever *asks third parties about* it (`crt.sh/?q=target.com` is fine — that's crt.sh, not
    the target). This enforces the skill's Rule 1 (passive only) at the transport layer.
  * SSRF GUARD — the resolved host must be a public address; loopback/private/link-local/
    reserved space is refused, so an allow-listed name that (via DNS rebinding) points
    inside the network can't be used to reach internal services.
  * AUDIT — every permitted fetch is recorded to the engagement audit trail.

Errors are returned as readable strings (never raised) because the caller feeds them
straight back to the model as tool output for it to adapt to.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
from urllib.parse import urlparse

from src.osint.active_probe import registrable_domain
from src.osint.http_client import async_client

log = logging.getLogger(__name__)

MAX_CHARS = 6000            # per-fetch body cap fed back to the model
_TIMEOUT = 20.0

# Passive intel / registry hosts the judge may query, keyed by registrable apex. Every one
# of these answers *about* domains/IPs without the judge touching the target. Extend
# consciously — see the skill's "Tools you will use" section for what each provides.
_ALLOWED_APEXES: frozenset[str] = frozenset({
    # DNS-over-HTTPS  (note: dns.google's registrable apex is itself — .google is a gTLD)
    "dns.google", "google.com",
    "cloudflare-dns.com", "cloudflare.com",
    # Certificate Transparency
    "crt.sh", "certspotter.com",
    # IP / ASN ownership + RIR RDAP
    "ipinfo.io", "he.net",   # bgp.he.net
    "arin.net", "ripe.net", "apnic.net", "lacnic.net", "afrinic.net",
    # Registry / registrar RDAP + WHOIS mirrors + the IANA bootstrap
    "iana.org",              # data.iana.org/rdap/dns.json
    "rdap.org",              # RDAP redirector
    "verisign.com", "centralnic.com", "identitydigital.services",
    "publicinterestregistry.org", "donuts.co", "nic.google", "markmonitor.com",
    "whois.vu", "viewdns.info", "rdap.net",
    # General corroboration (org identity, corporate registries, news)
    "wikipedia.org", "wikidata.org", "opencorporates.com",
    "duckduckgo.com", "serpapi.com",
})


def _err(msg: str) -> str:
    return f"[fetch refused] {msg}"


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _apex_allowed(host: str) -> bool:
    """True when the host's registrable apex is on the allowlist (so `rdap.verisign.com`
    and `dns.google` both pass via their apex)."""
    if not host:
        return False
    apex = registrable_domain(host) or host
    return apex in _ALLOWED_APEXES or host in _ALLOWED_APEXES


def _is_forbidden_target(host: str, forbid: set[str]) -> bool:
    """True when the host IS, or is a subdomain of, any target/seed domain under
    investigation — those must never be contacted directly."""
    if not host or not forbid:
        return False
    apex = registrable_domain(host) or host
    if apex in forbid or host in forbid:
        return True
    return any(host == d or host.endswith("." + d) for d in forbid)


def _public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local
                or a.is_reserved or a.is_multicast or a.is_unspecified)


def _resolves_public(host: str) -> bool:
    """Every resolved address for `host` must be public — guards against an allow-listed
    name that (via DNS rebinding / split-horizon) points at internal space."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {i[4][0] for i in infos}
    return bool(addrs) and all(_public_ip(a) for a in addrs)


def _gate(url: str, forbid: set[str]) -> str | None:
    """Return an error string if `url` fails any gate, else None (permitted)."""
    scheme = (urlparse(url).scheme or "").lower()
    if scheme not in ("http", "https"):
        return _err(f"scheme '{scheme}' not allowed (http/https only)")
    host = _host_of(url)
    if not host:
        return _err("could not parse a host from the URL")
    if _is_forbidden_target(host, forbid):
        return _err(f"'{host}' is a target under investigation — the judge is passive-only "
                    "and must not contact it; query a third party about it instead")
    if not _apex_allowed(host):
        return _err(f"'{host}' is not an allow-listed passive-intel source")
    if not _resolves_public(host):
        return _err(f"'{host}' does not resolve to a public address")
    return None


def _readable(content_type: str, body: str) -> str:
    """JSON/text passes through (truncated); HTML is stripped to readable text."""
    ct = (content_type or "").lower()
    if "html" in ct:
        body = re.sub(r"(?is)<(script|style|noscript|svg|head|nav|footer)[^>]*>.*?</\1>", " ", body)
        body = re.sub(r"(?s)<[^>]+>", " ", body)
        body = re.sub(r"\s+", " ", body).strip()
    return body[:MAX_CHARS]


async def passive_fetch(url: str, forbid_domains: set[str] | None = None) -> str:
    """Fetch a single passive-intel URL and return its body as readable text (never raises).

    Refuses anything that isn't an allow-listed source, that targets an investigated domain
    directly, or that resolves to non-public space. Records the call to the audit trail.
    """
    forbid = {d for d in (forbid_domains or set()) if d}
    gate = _gate(url, forbid)
    if gate:
        return gate

    host = _host_of(url)
    try:
        from src.osint import audit_exec
        await audit_exec.record_api_call("attribution-judge", url, target=host)
    except Exception:
        pass

    try:
        async with async_client(follow_redirects=True,
                                headers={"Accept": "application/json, text/html;q=0.9, */*;q=0.5"},
                                timeout=_TIMEOUT) as client:
            r = await client.get(url)
    except Exception as exc:
        return _err(f"request to '{host}' failed: {exc}")

    # A redirect must not carry us off the allowlist or onto a target.
    final_host = _host_of(str(getattr(r, "url", url)))
    if final_host and final_host != host:
        if _is_forbidden_target(final_host, forbid):
            return _err(f"redirected to target '{final_host}' — refused")
        if not _apex_allowed(final_host):
            return _err(f"redirected to non-allowlisted '{final_host}' — refused")

    status = getattr(r, "status_code", 0)
    body = _readable(r.headers.get("content-type", ""), r.text or "")
    if not body:
        return f"[{status}] (empty body from {host})"
    return f"[{status} {host}]\n{body}"


async def passive_search(query: str, num: int = 6) -> str:
    """Web search (SerpAPI→DuckDuckGo) returning compact 'title — url — snippet' lines.

    Search is inherently third-party (we ask the engine, not the target), so it needs no
    per-domain block; it's audited like any fetch. Runs the synchronous `web_search` in a
    worker thread so it doesn't block the event loop."""
    import asyncio
    from src.osint.web_research import web_search
    try:
        from src.osint import audit_exec
        await audit_exec.record_api_call("attribution-judge", f"search: {query}")
    except Exception:
        pass
    try:
        results = await asyncio.to_thread(web_search, query, num)
    except Exception as exc:
        return _err(f"search failed: {exc}")
    if not results:
        return "(no results)"
    lines = [f"- {r.get('title', '')} — {r.get('link', '')} — {r.get('snippet', '')}"
             for r in results[:num]]
    return "\n".join(lines)
