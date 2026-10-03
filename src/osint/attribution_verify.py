"""Candidate verification for the attribution engine.

Given a candidate domain + the target CompanyIdentity, run directed registration
checks on the candidate itself (RDAP, then a WHOIS fallback, plus registry-grade
AS-owner lookup) and emit weighted Signals → a verdict. Also derives a
CompanyIdentity from seed records (_identity_from / _registrant_term) and applies
the optional AI judge. All network I/O is injected, so this is testable offline.
"""
from __future__ import annotations

import asyncio
import logging
import re
import shutil
from typing import Awaitable, Callable, Optional

from src.osint.active_probe import registrable_domain
from src.osint.attribution_model import (
    NEEDS_REVIEW,
    NO_MATCH,
    VERIFIED,
    W_AS_OWNER,
    W_EMAIL,
    W_NS_DIRECT,
    W_NS_INDIRECT,
    W_ORG,
    W_REGISTRAR,
    Candidate,
    CompanyIdentity,
    Signal,
    _contact_emails,
    _email_domain,
    _FREEMAIL_DOMAINS,
    _is_managed_ns,
    _is_privacy_org,
    _norm_org,
    _org_hit,
    _PROXY_EMAIL_DOMAINS,
    _rec_matches_org_or_email,
)

log = logging.getLogger(__name__)


# ── verification ─────────────────────────────────────────────────────────────
Rdap = Callable[[str], Awaitable[dict]]


async def _default_rdap(domain: str) -> dict:
    from src.osint.passive import rdap_lookup
    return await rdap_lookup(domain)


# ── AS-owner lookup (registry-grade "who owns this candidate's netblock") ──
# Returns {asn, as_name, descr, source_server} or {} — verify() emits a Signal
# when as_name/descr matches the target org. Injected so unit tests skip it.
AsOwner = Callable[[str], Awaitable[dict]]


async def _default_as_owner(domain: str) -> dict:
    """Resolve `domain` → first A → ASN (Team Cymru) → RIPE-DB aut-num org.

    Best-effort: any failure returns {} so the verify pipeline never breaks on
    an AS lookup timeout. Talks only to Cloudflare DoH / Team Cymru / RIPE-DB.
    """
    try:
        from src.osint import http_client, passive
        from src.osint.asn_orgname import asn_org_lookup, source_server as _srv
        async with http_client.async_client() as client:
            ips = await passive._doh(client, domain, "A")
            if not ips:
                return {}
            info = await passive._asn_for_ip(client, ips[0])
        asn = str((info or {}).get("asn") or "").strip()
        if not asn:
            return {}
        rec = await asn_org_lookup(asn)
        if not rec:
            return {}
        return {"asn": rec.get("asn", asn), "as_name": rec.get("as_name", ""),
                "descr": rec.get("descr", ""), "source_server": _srv()}
    except Exception:
        return {}


# ── WHOIS fallback ────────────────────────────────────────────────────────────
# RDAP is often MORE GDPR-redacted than the registrar's WHOIS (and some ccTLDs serve no
# RDAP at all), so an org/contact visible in `whois` can be absent from RDAP. When an RDAP
# record carries no usable contact data, fall back to WHOIS and parse the same signals out
# of it. The fallback only runs when a `whois` fetcher is supplied — verify() called bare
# stays pure-RDAP (and offline in tests).
Whois = Callable[[str], Awaitable[dict]]

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_NS_RE = re.compile(r"(?im)^\s*(?:name\s*server|nserver|name_server)\s*[:.]?\s*(\S+)")
# whois key prefixes → RDAP-style role, so the SAME verify() checks fire on WHOIS data.
_ROLE_PREFIXES = {
    "registrant": ("registrant",),
    "administrative": ("admin", "administrative"),
    "technical": ("tech", "technical"),
}


def _parse_whois_kv(raw: str) -> dict:
    """Flatten raw whois text into a {key: value} dict (first occurrence wins), matching the
    shape passive.whois_lookup produces so _parse_whois_record can consume either source."""
    parsed: dict = {}
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or line[0] in "%#" or ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip().lower().replace(" ", "_")
        v = v.strip()
        if k and v and k not in parsed:
            parsed[k] = v
    return parsed


async def _default_whois(domain: str) -> dict:
    """WHOIS via the LOCAL `whois` binary (unlimited, authoritative — the same source as an
    operator's `whois <domain>` command), falling back to the HackerTarget HTTP whois only if
    the binary is absent. The old HTTP-only path was rate-limited (~50/day), so a big batch
    silently ran dry and every later domain came back NEEDS REVIEW even when whois shows the org."""
    binary = shutil.which("whois")
    safe_domain = (domain or "").strip()
    # A domain/nameserver reaching here can be third-party-controlled (RDAP nameservers,
    # reverse-WHOIS API responses). A leading '-' would be read by the `whois` binary as
    # an option — e.g. `-hEVIL.com` redirects the query to an attacker's WHOIS server. A
    # real domain starts alphanumeric; anything else skips the binary and uses the safe
    # HTTP fallback below. See audit finding M7.
    if binary and safe_domain and safe_domain[0].isalnum():
        try:
            from src.osint import audit_exec
            # run_with_timeout kills+reaps on timeout so a bulk attribution run doesn't
            # leak a whois child per slow domain.
            out = await audit_exec.run_with_timeout(
                binary, safe_domain, timeout=20.0,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            raw = out.decode("utf-8", "replace")
            if raw.strip():
                return {"raw": raw, "parsed": _parse_whois_kv(raw)}
        except (asyncio.TimeoutError, OSError, Exception) as exc:
            log.warning("attribution local whois failed for %s: %s", domain, exc)
    from src.osint.passive import whois_lookup
    return await whois_lookup(domain)


def _parse_whois_record(domain: str, whois_result: dict) -> dict:
    """Turn whois_lookup's {raw, parsed} into the record shape verify() reads from RDAP:
    per-role contacts (org/name/email), all emails, nameservers, and the authoritative
    whois server as provenance."""
    parsed = (whois_result or {}).get("parsed") or {}
    raw = (whois_result or {}).get("raw") or ""
    contacts: dict[str, dict] = {}
    for role, prefixes in _ROLE_PREFIXES.items():
        c: dict[str, str] = {}
        for k, v in parsed.items():
            if not v or not any(k.startswith(p + "_") for p in prefixes):
                continue
            if ("organization" in k or "organisation" in k or k.endswith("_org")) and "org" not in c:
                c["org"] = v
            elif k.endswith("_name") and "name" not in c:
                c["name"] = v
            elif "email" in k and "email" not in c:
                c["email"] = v
        if c:
            contacts[role] = c
    emails = sorted({m.group(0).lower() for m in _EMAIL_RE.finditer(raw)})
    nameservers = sorted({m.group(1).strip().lower().rstrip(".") for m in _NS_RE.finditer(raw)})
    server = parsed.get("registrar_whois_server") or parsed.get("whois_server") or "whois"
    return {"domain": domain, "found": bool(contacts or emails or nameservers),
            "contacts": contacts, "emails": emails, "nameservers": nameservers[:20],
            "source_server": server}


def _has_checkable(rec: dict) -> bool:
    """Whether a record carries anything verify() can actually check against."""
    if not rec or rec.get("error") or not rec.get("found"):
        return False
    reg = rec.get("registrant") or {}
    return bool(_contact_emails(rec)
                or any((c.get("org") or c.get("name")) for c in (rec.get("contacts") or {}).values())
                or reg.get("org") or reg.get("name")
                or any(not _is_managed_ns(ns) for ns in (rec.get("nameservers") or [])))


async def _lookup(domain: str, *, rdap: Rdap, whois: Optional[Whois]) -> dict:
    """RDAP with a WHOIS fallback: query RDAP; if it yields no checkable contact data AND a
    `whois` fetcher was supplied, parse the WHOIS record instead. Never raises."""
    try:
        rec = await rdap(domain)
    except Exception as exc:
        log.warning("attribution RDAP failed for %s: %s", domain, exc)
        rec = {}
    if _has_checkable(rec) or whois is None:
        return rec or {"domain": domain, "found": False}
    try:
        wrec = _parse_whois_record(domain, await whois(domain))
    except Exception as exc:
        log.warning("attribution WHOIS fallback failed for %s: %s", domain, exc)
        return rec or {"domain": domain, "found": False}
    return wrec if wrec.get("found") else (rec or wrec)


async def _check_as_owner(as_owner: Optional[AsOwner], domain: str,
                          identity: CompanyIdentity, record_out: Optional[dict],
                          add) -> None:
    """Optional AS-owner ownership check: is the candidate's IP netblock registered to the
    org (per RIPE-DB / RADb / APNIC / ARIN / LACNIC / AFRINIC)? Stashes the AS record into
    `record_out` for the AI judge and adds an `as_owner` Signal on a name match. Shared by
    the redacted-domain early path and section 5 so the two can never silently diverge."""
    if as_owner is None:
        return
    try:
        as_rec = await as_owner(domain)
    except Exception:
        as_rec = {}
    if not (as_rec and as_rec.get("asn")):
        return
    # Stash into record_out so the AI judge can see the AS-ownership context.
    if record_out is not None:
        record_out["as_owner"] = as_rec
    blob = _norm_org(f"{as_rec.get('as_name','')} {as_rec.get('descr','')}")
    for nm in identity.norm_names:
        if nm and nm in blob:
            label = as_rec.get("as_name") or as_rec.get("descr") or ""
            add("as_owner",
                f"AS{as_rec['asn']} '{label}' registered to the org (RIR/IRR)",
                W_AS_OWNER, as_rec.get("source_server", "rir"))
            break


async def verify(domain: str, identity: CompanyIdentity, *,
                 rdap: Optional[Rdap] = None,
                 whois: Optional[Whois] = None,
                 ns_rdap: Optional[Rdap] = None,
                 as_owner: Optional[AsOwner] = None,
                 always_check_as_owner: bool = True,
                 record_out: Optional[dict] = None) -> tuple[str, list[Signal]]:
    """Directed check: does `domain`'s OWN registration point back to `identity`?
    Returns (verdict, signals). RDAP/WHOIS I/O is injectable for offline tests; when a
    `whois` fetcher is given, a redacted/empty RDAP record falls back to WHOIS. Pass a dict
    as `record_out` to receive the fetched record (so an AI judge can reuse it, no re-fetch).

    When `as_owner` is supplied (or `None` = skip), also checks whether the resolved IP's
    owning-AS registry-name matches the target org — a registry-grade network-ownership
    signal separate from the domain-registration signals above. Streaming callers set it
    to `_default_as_owner`; direct unit tests pass `None` to keep the check offline."""
    rdap = rdap or _default_rdap
    ns_rdap = ns_rdap or rdap
    rec = await _lookup(domain, rdap=rdap, whois=whois)
    if record_out is not None:
        record_out.clear()
        record_out.update(rec)
    checkable = _has_checkable(rec)

    server = rec.get("source_server") or rec.get("source") or "rdap"
    signals: list[Signal] = []
    seen: set[tuple] = set()

    def add(source: str, evidence: str, weight: float, src_server: str = server) -> None:
        key = (source, evidence)
        if key not in seen:
            seen.add(key)
            signals.append(Signal(source, evidence, weight, src_server))

    if not checkable:
        # Domain-side data unusable — but the AS-owner check is a separate axis of evidence
        # (registry ownership of the netblock) that CAN still fire when everything else is
        # redacted. Skip the domain checks, run just the AS-owner check, decide from that.
        await _check_as_owner(as_owner, domain, identity, record_out, add)
        return (VERIFIED, signals) if signals else (NEEDS_REVIEW, [])

    # 1. contact-email domain on a company domain (strongest, survives GDPR)
    for em in _contact_emails(rec):
        ed = _email_domain(em)
        if not ed or ed in _PROXY_EMAIL_DOMAINS or ed in _FREEMAIL_DOMAINS:
            continue
        if ed in identity.email_domains:
            add("contact_email", f"contact email {em} on company domain {ed}", W_EMAIL)

    # 2. nameserver ownership (never redacted)
    for ns in (rec.get("nameservers") or []):
        apex = registrable_domain(ns)
        if not apex:
            continue
        if apex in identity.domains:
            add("ns_ownership", f"nameserver {ns} on company domain {apex}", W_NS_DIRECT)
        elif not _is_managed_ns(ns):
            ns_rec = await _lookup(apex, rdap=ns_rdap, whois=whois)
            if _has_checkable(ns_rec) and _rec_matches_org_or_email(ns_rec, identity):
                add("ns_ownership", f"nameserver {ns} → {apex} registered to the org",
                    W_NS_INDIRECT, ns_rec.get("source_server") or server)

    # 3. registrant / admin / tech org name (per-role, plus the merged registrant field —
    #    some records/paths populate the merged registrant but not the per-role contacts).
    org_seen: set[str] = set()
    role_orgs = [(role, (c.get("org") or c.get("name") or "")) for role, c in (rec.get("contacts") or {}).items()]
    reg = rec.get("registrant") or {}
    role_orgs.append(("registrant", reg.get("org") or reg.get("name") or ""))
    for role, org in role_orgs:
        if org and org.lower() not in org_seen and _org_hit(org, identity):
            org_seen.add(org.lower())
            add("rdap_org", f"{role} org '{org}' matches the target", W_ORG)

    # 4. registrar (weak — brand-protection registrars are shared across an org's estate)
    reg = rec.get("registrar") or ""
    if reg and _norm_org(reg) in identity.registrars:
        add("registrar", f"registrar '{reg}' matches the org's known registrar", W_REGISTRAR)

    # 5. AS-owner name — the org registered as owner of the candidate's IP netblock,
    # per RIPE-DB / RADb / APNIC / ARIN / LACNIC / AFRINIC. Authoritative for network
    # ownership even when domain-side registration is fully privacy-redacted. Optional:
    # only runs when the caller wires an `as_owner` fetcher. When a stronger domain-side
    # signal already fired AND nothing will consume the AS context (AI judge off), skip the
    # network round-trip — `always_check_as_owner=False` opts into that fast path.
    if not signals or always_check_as_owner:
        await _check_as_owner(as_owner, domain, identity, record_out, add)

    if signals:
        return VERIFIED, signals
    # We got past the checkable guard above, so the data was present — nothing matched.
    return NO_MATCH, signals


async def _identity_from(owner_name: Optional[str], seeds, *, rdap: Rdap,
                         whois: Optional[Whois]) -> tuple[CompanyIdentity, list[str]]:
    """Build the company identity from the operator's name PLUS each seed's OWN registration
    (org names + non-proxy email domains) — so 'same owner as my seed' matches without the
    operator typing the org by hand. Also returns reverse-WHOIS pivot terms for discovery."""
    names = [owner_name] if owner_name else []
    email_domains = {registrable_domain(s) for s in seeds if s}
    terms: list[str] = []
    for seed in seeds:
        rec = await _lookup(seed, rdap=rdap, whois=whois)
        role_orgs = [(c.get("org") or c.get("name")) for c in (rec.get("contacts") or {}).values()]
        reg = rec.get("registrant") or {}
        role_orgs.append(reg.get("org") or reg.get("name"))
        for nm in role_orgs:
            if nm and not _is_privacy_org(nm):       # don't let a redacted seed poison the identity
                names.append(nm)
        for em in _contact_emails(rec):
            ed = _email_domain(em)
            if ed and ed not in _PROXY_EMAIL_DOMAINS and ed not in _FREEMAIL_DOMAINS:
                email_domains.add(ed)
        t = _registrant_term(rec)
        if t:
            terms.append(t)
    if owner_name:
        terms.append(owner_name)
    identity = CompanyIdentity.build(names or ["?"], list(seeds), email_domains=email_domains)
    return identity, terms


async def verify_domain(domain: str, owner_name: str, owned_domains,
                        *, rdap: Optional[Rdap] = None, whois: Optional[Whois] = None,
                        as_owner: Optional[AsOwner] = None,
                        ai: bool = False, ai_invoke=None) -> Candidate:
    """Standalone 'is this one domain theirs?' — derive the identity from the owner name AND
    the seed domains' own registration, then verify (RDAP with a WHOIS fallback). When `ai`
    is set, the agentic web judge runs and BECOMES the primary verdict (the deterministic
    signals stay attached for audit). `as_owner=None` skips the AS-owner check (offline
    tests); pass `_default_as_owner` (or any callable) to enable it."""
    rdap = rdap or _default_rdap
    whois = whois if whois is not None else _default_whois
    identity, _terms = await _identity_from(owner_name, owned_domains, rdap=rdap, whois=whois)
    rec_out: dict = {}
    dom = registrable_domain(domain)
    verdict, signals = await verify(dom, identity, rdap=rdap, whois=whois,
                                     as_owner=as_owner, record_out=rec_out)
    cand = Candidate(domain=dom, signals=signals, verdict=verdict)
    if ai:
        await _apply_ai_judge(cand, identity, dict(rec_out), ai_invoke)
    return cand


async def _apply_ai_judge(cand: Candidate, identity: CompanyIdentity, record: dict, ai_invoke) -> None:
    """Run the agentic web judge on a candidate and, if it returns a verdict, make it the
    PRIMARY verdict — the deterministic verdict is preserved under cand.ai['rule_verdict'] and
    the signals stay attached, so the audit trail keeps both. When the AI leg produces nothing
    (model error / no verdict) it returns an ai_judge_failed marker instead: the deterministic
    verdict stands, but the marker is attached to cand.ai so the panel can show the AI leg
    produced no result rather than silently presenting the rules-only verdict as AI-confirmed."""
    from src.osint import attribution_ai
    res = await attribution_ai.judge(cand.domain, identity, record=record, invoke=ai_invoke)
    if res and res.get("panel"):
        cand.ai = {**res, "rule_verdict": cand.verdict}
        cand.verdict = res["panel"]
    elif res and res.get("ai_judge_failed"):
        # AI leg failed/empty — keep the deterministic verdict, but surface the miss so the UI
        # can flag it (never overwrite the verdict with a marker that has no panel state).
        cand.ai = {**res, "rule_verdict": cand.verdict}


# ── identity seeding helper (used by _identity_from) ──────────────────────────
def _registrant_term(rec: dict) -> str:
    """The best reverse-WHOIS pivot term from a seed's record (RDAP or WHOIS): a non-proxy
    contact email, else the registrant/admin/tech org."""
    for em in _contact_emails(rec):
        ed = _email_domain(em)
        if ed and ed not in _PROXY_EMAIL_DOMAINS and ed not in _FREEMAIL_DOMAINS:
            return em
    contacts = rec.get("contacts") or {}
    for role in ("registrant", "administrative", "technical"):
        c = contacts.get(role) or {}
        if c.get("org") or c.get("name"):
            return c.get("org") or c.get("name")
    reg = rec.get("registrant") or {}
    return reg.get("org") or reg.get("name") or ""
