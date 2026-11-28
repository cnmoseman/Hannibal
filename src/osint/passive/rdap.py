"""RDAP and reverse-WHOIS registration intel (passive).

Structured registration data via RDAP (with a jCard/vcard parser) and
reverse-WHOIS lookups. Passive: both query third-party registration APIs,
never the target itself.
"""
from __future__ import annotations

import httpx

from src.osint import audit_exec

from src.osint import http_client

from ._common import _TIMEOUT, _host_of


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
            audit_exec.count_call("rdap")   # passive API budget (recon run caps)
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
            audit_exec.count_call("reverse-whois")   # passive API budget (recon run caps)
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
