"""Owner attribution + verification engine.

Turns a company NAME and/or seed domain into candidate domains the org owns
(discovery, via reverse-WHOIS), and — the higher-value half — VERIFIES whether a
candidate's OWN registration points back to the org (directed checks on the
candidate itself). See docs/prd/attribution-engine.md.

Every finding is a `Signal` tagged with the actual `source_server` that supplied it
(e.g. rdap.verisign.com), so a verdict is auditable at a glance. All network I/O is
injected, so the engine is unit-testable offline.

Phase 1: reverse-WHOIS discovery + full verification. Phase 2 adds the KEYLESS discovery
feeders (cert-SAN, same-nameserver, ASN co-tenancy) in attribution_discover.py — they surface
extra candidate apexes with weight-0.0 provenance signals when no WhoisXML key is set; the
verdict still derives purely from each candidate's own registration.
"""
from __future__ import annotations

import asyncio
import logging
import re
import shutil
from dataclasses import dataclass, field
from typing import AsyncIterator, Awaitable, Callable, Optional

from src.osint.active_probe import registrable_domain

log = logging.getLogger(__name__)

# ── verdicts ────────────────────────────────────────────────────────────────
VERIFIED = "verified"          # ≥1 record ties the candidate to the org (inclusive)
NEEDS_REVIEW = "needs_review"  # no public data to check → operator verifies by hand
NO_MATCH = "no_match"          # data present, none of it referenced the org

# ── signal weights (tune against a real org) ────────────────────────────────
W_EMAIL = 0.85         # contact email on a company domain — very strong, redaction-proof
W_NS_DIRECT = 0.80     # nameserver on a company domain (ns1.test.com)
W_NS_INDIRECT = 0.70   # nameserver apex separately registered to the org
W_AS_OWNER = 0.65      # candidate's IP is on an AS whose RIPE-DB org matches the target
W_ORG = 0.55           # registrant/admin/tech org name matches (most-redacted field)
W_REGISTRAR = 0.15     # same brand-protection registrar — weak corroboration
W_DISCOVERY = 0.0      # provenance-only: a keyless-discovery signal explains WHY a domain
                       # surfaced but NEVER contributes to a verdict (discovery finds,
                       # verification judges). See attribution_discover.py.

# Registrant contact e-mail domains that are privacy proxies (never a real owner).
_PROXY_EMAIL_DOMAINS = frozenset({
    "withheldforprivacy.com", "whoisguard.com", "domainsbyproxy.com", "whoisprivacy.com",
    "privacyprotect.org", "contactprivacy.com", "whoisprivacyprotect.com", "1api.net",
    "privacyguardian.org", "identity-protect.org", "anonymize.com", "data-protected.net",
    "gandi.net", "porkbun.com", "namecheap.com",
    # Corporate/brand-protection REGISTRARS — an email at these domains is the registrar's
    # (e.g. abuse@comlaude.com), never the owner. Structural contact-only extraction already
    # drops the registrar entity; this is belt-and-suspenders if one leaks into a contact.
    "comlaude.com", "markmonitor.com", "cscglobal.com", "csc-global.com", "safenames.net",
    "nom-iq.com", "godaddy.com", "tucows.com", "enom.com", "key-systems.net", "ionos.com",
})
# Org-name strings that mean "owner hidden", not a real owner — must never seed the identity
# or count as a match (they cluster thousands of unrelated domains together).
_PRIVACY_ORG_TOKENS = (
    "privacy", "proxy", "whois", "redacted", "protect", "withheld", "masked", "guard",
    "anonymi", "not disclosed", "data protected", "domains by proxy", "identity protection",
)
# Free-mail domains — a personal mailbox, not an org identity.
_FREEMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "yahoo.com", "aol.com",
    "protonmail.com", "proton.me", "icloud.com", "gmx.com", "mail.com", "yandex.com",
    "live.com", "msn.com", "me.com", "qq.com", "163.com",
})
# Substrings that mark a nameserver as MANAGED (third-party DNS) — a managed NS is
# "no signal", never a false ownership match.
_MANAGED_NS_TOKENS = (
    "awsdns", "cloudflare", "azure-dns", "googledomains", "google.com", "domaincontrol",
    "registrar-servers", "akam.net", "akamai", "nsone.net", "ultradns", "dnsmadeeasy",
    "he.net", "dnsimple", "name-services", "worldnic", "dns.he", "cscdns", "markmonitor",
    "cloudns", "digitalocean", "linode", "vercel-dns", "netlify", "gandi.net", "dnspod",
)
# Corporate suffixes stripped when normalizing an org name for comparison.
_ORG_SUFFIXES = (
    "incorporated", "inc", "corporation", "corp", "company", "co", "llc", "llp", "lp",
    "ltd", "limited", "gmbh", "ag", "sa", "sas", "sarl", "srl", "spa", "bv", "nv", "plc",
    "pty", "group", "holdings", "holding", "international", "worldwide", "global",
    # Nordic / other national legal forms (AB=Sweden, Oy/Oyj=Finland, AS/ApS=Denmark/Norway…)
    "ab", "oy", "oyj", "as", "aps", "asa", "kk", "pte", "kg", "ug", "ooo", "bvba", "sro",
)


# ── normalization helpers ───────────────────────────────────────────────────
def _norm_org(name: str) -> str:
    """Lowercase, drop punctuation and corporate suffixes, collapse whitespace, so
    'Test, Inc.' and 'TEST INCORPORATED' both reduce to 'test'."""
    s = "".join(c if c.isalnum() or c.isspace() else " " for c in (name or "").lower())
    toks = [t for t in s.split() if t and t not in _ORG_SUFFIXES]
    return " ".join(toks)


def _email_domain(email: str) -> str:
    e = (email or "").strip().lower()
    return e.rsplit("@", 1)[-1] if "@" in e else ""


def _contact_emails(rec: dict) -> list[str]:
    """Only the registrant/admin/tech CONTACT emails — never the registrar/abuse address.
    A whois/RDAP record's blanket email list includes the registrar abuse contact (e.g.
    abuse@comlaude.com), which is infrastructure, NOT the owner; using it would falsely
    'verify' every domain at that registrar. Owner-signal extraction reads contacts only."""
    out: list[str] = []
    for role in ("registrant", "administrative", "technical"):
        em = ((rec.get("contacts") or {}).get(role) or {}).get("email")
        if em:
            out.append(em)
    reg_em = (rec.get("registrant") or {}).get("email")   # merged registrant (a contact, not registrar)
    if reg_em and reg_em not in out:
        out.append(reg_em)
    return out


def _is_managed_ns(ns: str) -> bool:
    n = (ns or "").lower()
    return any(tok in n for tok in _MANAGED_NS_TOKENS)


# ── data model ──────────────────────────────────────────────────────────────
@dataclass
class Signal:
    source: str            # method: contact_email | ns_ownership | rdap_org | registrar | reverse_whois
    evidence: str          # human-readable justification
    weight: float
    source_server: str = ""  # the host that actually supplied this datum (provenance)


@dataclass
class Candidate:
    domain: str
    signals: list[Signal] = field(default_factory=list)
    verdict: str = NEEDS_REVIEW
    ai: Optional[dict] = None            # additive LLM second opinion {verdict, confidence, reason}

    @property
    def score(self) -> float:
        """Sum of the strongest weight PER source category — multiple emails don't stack."""
        by_source: dict[str, float] = {}
        for s in self.signals:
            by_source[s.source] = max(by_source.get(s.source, 0.0), s.weight)
        return round(sum(by_source.values()), 3)

    def as_dict(self) -> dict:
        return {
            "domain": self.domain, "verdict": self.verdict, "score": self.score,
            "signals": [{"source": s.source, "evidence": s.evidence,
                         "weight": s.weight, "source_server": s.source_server}
                        for s in self.signals],
            "ai": self.ai,
        }


@dataclass
class CompanyIdentity:
    names: list[str]                 # aliases (raw)
    domains: set[str]                # owned registrable apexes
    email_domains: set[str]          # owned email domains (usually == domains)
    registrars: set[str] = field(default_factory=set)  # normalized registrar names

    @property
    def norm_names(self) -> list[str]:
        return [n for n in (_norm_org(x) for x in self.names) if n]

    @classmethod
    def build(cls, names, domains, *, email_domains=None, registrars=None) -> "CompanyIdentity":
        doms = {registrable_domain(d) for d in domains if d}
        return cls(
            names=[n for n in names if n],
            domains=doms,
            email_domains={registrable_domain(d) for d in (email_domains or domains) if d} | doms,
            registrars={_norm_org(r) for r in (registrars or []) if r},
        )


# ── org / email matching ────────────────────────────────────────────────────
def _is_privacy_org(name: str) -> bool:
    """True if an org string is a privacy/proxy placeholder, not a real owner."""
    n = (name or "").lower()
    return any(t in n for t in _PRIVACY_ORG_TOKENS)


def _org_hit(org: str, identity: CompanyIdentity) -> bool:
    if _is_privacy_org(org):
        return False                              # 'Redacted for Privacy' etc. is not an owner
    no = _norm_org(org)
    if not no:
        return False
    return any(n and (n in no or no in n) for n in identity.norm_names)


def _rec_matches_org_or_email(rec: dict, identity: CompanyIdentity) -> bool:
    """Whether an RDAP record's registrant org or any contact email ties it to the org."""
    for c in (rec.get("contacts") or {}).values():
        if _org_hit(c.get("org") or c.get("name") or "", identity):
            return True
    reg = rec.get("registrant") or {}
    if _org_hit(reg.get("org") or reg.get("name") or "", identity):
        return True
    for em in _contact_emails(rec):
        ed = _email_domain(em)
        if ed and ed in identity.email_domains and ed not in _PROXY_EMAIL_DOMAINS:
            return True
    return False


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


# ── discovery + orchestration ────────────────────────────────────────────────
ReverseWhois = Callable[[str, str], Awaitable[dict]]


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


def rank(candidates: list[Candidate]) -> list[Candidate]:
    """Merge duplicate domains (union signals), then order verified → needs_review →
    no_match, each by descending score."""
    merged: dict[str, Candidate] = {}
    for c in candidates:
        m = merged.get(c.domain)
        if m is None:
            merged[c.domain] = Candidate(c.domain, list(c.signals), c.verdict, c.ai)
        else:
            have = {(s.source, s.evidence) for s in m.signals}
            m.signals.extend(s for s in c.signals if (s.source, s.evidence) not in have)
            if c.verdict == VERIFIED or m.verdict == VERIFIED:
                m.verdict = VERIFIED
            if m.ai is None and c.ai is not None:
                m.ai = c.ai
    order = {VERIFIED: 0, NEEDS_REVIEW: 1, NO_MATCH: 2}
    return sorted(merged.values(), key=lambda c: (order.get(c.verdict, 3), -c.score))


OrgToAsns = Callable[[str], Awaitable[list]]
PtrSweep = Callable[[str], Awaitable[dict]]


async def attribute(owner_name: Optional[str] = None, seeds=(), *,
                    rdap: Optional[Rdap] = None,
                    whois: Optional[Whois] = None,
                    reverse_whois: Optional[ReverseWhois] = None,
                    wx_key: Optional[str] = None,
                    active_favicon: bool = False,
                    as_owner: Optional[AsOwner] = None,
                    org_to_asns: Optional[OrgToAsns] = None,
                    ptr_sweep: bool = False,
                    ptr_sweeper: Optional[PtrSweep] = None,
                    ai: bool = False, ai_invoke=None) -> AsyncIterator[dict]:
    """Discover candidate owned-domains from a company name and/or seed domain(s), verify
    each, and stream events: {type: candidate|info|ranking|asn_candidate}. Discovery uses
    reverse-WHOIS (WhoisXML, key-gated) PLUS a keyless AS-name search against RIPE-DB — each
    matching aut-num is emitted as an `asn_candidate` for the operator to feed into Scope
    Expansion. Verification always runs on whatever candidates surface, with a WHOIS
    fallback when RDAP is redacted.

    When `ptr_sweep=True`, each STRONG-match asn_candidate is also PTR-swept (small
    prefixes only, bounded) and any registrable domains discovered are folded into the
    candidate set for verification. Adds seconds-to-minutes depending on the AS's size."""
    rdap = rdap or _default_rdap
    whois = whois if whois is not None else _default_whois
    seeds = [registrable_domain(s) for s in seeds if s]

    # Identity + reverse-WHOIS pivot terms from the operator name + each seed's registration.
    identity, terms = await _identity_from(owner_name, seeds, rdap=rdap, whois=whois)

    # Reverse-WHOIS discovery (WhoisXML key-gated) AND the keyless feeders — both always run.
    if reverse_whois is None:
        from src.osint.passive import reverse_whois as _rw
        reverse_whois = _rw
    from src.osint.passive import _api_key
    if not wx_key:
        wx_key = _api_key("whoisxml_api_key", "WHOISXML_API_KEY")

    discovered: set[str] = set()
    disc_signals: dict[str, list[Signal]] = {}
    if wx_key and terms:
        for term in dict.fromkeys(terms):
            try:
                res = await reverse_whois(term, wx_key)
            except Exception as exc:
                yield {"type": "info", "message": f"reverse-WHOIS failed for '{term}': {exc}"}
                continue
            for d in (res.get("domains") or []):
                apex = registrable_domain(d)
                if apex and apex not in identity.domains:
                    discovered.add(apex)

    # Keyless discovery feeders (cert-SAN / same-NS / ASN co-tenancy, plus favicon when the
    # operator authorized the active fetch). ALWAYS run and MERGE with any keyed reverse-WHOIS
    # results — a WhoisXML key AUGMENTS the keyless methods, it must never REPLACE them (running
    # them only in the no-key branch silently dropped every cert-SAN/same-NS/ASN/favicon
    # candidate the moment a key was configured). Each apex carries a weight-0.0 provenance
    # Signal, so the operator sees WHY it surfaced without it swaying a verdict.
    shodan_key = _api_key("shodan_api_key", "SHODAN_API_KEY")
    try:
        from src.osint import attribution_discover, http_client
        async with http_client.async_client() as client:
            found = await asyncio.wait_for(
                attribution_discover.discover(identity, seeds, client=client,
                                              shodan_key=shodan_key,
                                              active_favicon=active_favicon),
                timeout=25.0)
        for apex, sigs in found.items():
            if apex and apex not in identity.domains and apex not in set(seeds):
                discovered.add(apex)
                disc_signals.setdefault(apex, []).extend(sigs)
    except Exception as exc:
        yield {"type": "info", "message": f"keyless discovery partial: {exc}"}
    if not wx_key:
        yield {"type": "info", "message":
               "Reverse-WHOIS discovery needs a WhoisXML API key — keyless feeders "
               "(cert-SAN / same-NS / ASN co-tenancy) still ran; verification also runs on "
               "any candidates you supply directly."}

    # Keyless AS-name discovery — search RIR/IRR aut-num objects for the org name.
    # Emits an `asn_candidate` event per matching AS so the operator can pull the AS's
    # prefixes through Scope Expansion. Never touches engagement scope itself.
    if org_to_asns is None:
        from src.osint.asn_orgname import org_to_asns as _default_org_to_asns
        org_to_asns = _default_org_to_asns
    asn_pivot_terms = [owner_name] if owner_name else []
    for t in terms:
        if t and t not in asn_pivot_terms:
            asn_pivot_terms.append(t)
    seen_asns: set[str] = set()
    strong_asns: list[str] = []       # queued for optional PTR-sweep discovery
    for term in asn_pivot_terms:
        try:
            hits = await org_to_asns(term)
        except Exception as exc:
            yield {"type": "info", "message": f"AS-name search failed for '{term}': {exc}"}
            continue
        for h in hits:
            asn = str(h.get("asn") or "")
            if not asn or asn in seen_asns:
                continue
            seen_asns.add(asn)
            yield {"type": "asn_candidate", **h, "pivot_term": term}
            if h.get("match_quality") == "strong":
                strong_asns.append(asn)

    # Optional PTR-sweep of the strong-match ASNs. Each host with a PTR contributes its
    # registrable_domain to the discovered set — a keyless, passive way to surface owned
    # domains that reverse-WHOIS misses (private/aged domains, subsidiary brands whose
    # WHOIS is unlinked). Bounded by the sweeper's own caps.
    if ptr_sweep and strong_asns:
        if ptr_sweeper is None:
            from src.osint.ptr_sweep import sweep_asn_default
            ptr_sweeper = sweep_asn_default
        for asn in strong_asns:
            try:
                res = await ptr_sweeper(asn)
            except Exception as exc:
                yield {"type": "info", "message": f"PTR-sweep AS{asn} failed: {exc}"}
                continue
            added = 0
            for apex in (res.get("domains") or []):
                normd = registrable_domain(apex)
                if normd and normd not in identity.domains and normd not in discovered:
                    discovered.add(normd)
                    added += 1
            n_ips = len(res.get("ips") or [])
            yield {"type": "info", "message":
                   f"PTR-sweep AS{asn}: {n_ips} PTR hit(s) across "
                   f"{len(res.get('swept_prefixes') or [])} prefix(es) → {added} new candidate(s)"}

    yield {"type": "info", "message": f"{len(discovered)} candidate domain(s) to verify"}
    async for ev in _verify_stream(discovered, identity, rdap=rdap, whois=whois,
                                   ai=ai, ai_invoke=ai_invoke,
                                   discovery_signals=disc_signals, as_owner=as_owner):
        yield ev


async def _verify_stream(domains, identity: CompanyIdentity, *, rdap: Rdap,
                         whois: Optional[Whois], ai: bool, ai_invoke,
                         discovery_signals: Optional[dict[str, list[Signal]]] = None,
                         as_owner: Optional[AsOwner] = None) -> AsyncIterator[dict]:
    """Verify each domain against `identity`, stream a 'candidate' event per host, then — when
    the AI judge is on — run the agentic web judge per candidate as the PRIMARY verdict and
    re-emit each updated candidate live. Ends with the final ranked list. Shared by discovery
    (attribute) and the explicit-list path (verify_many).

    Bounded concurrency: up to 8 parallel RDAP/WHOIS lookups, then up to 4 parallel AI judge
    calls (each does live web research — the slow leg)."""
    unique = sorted({d for d in domains if d})
    out: list[Candidate] = []
    records: dict[str, dict] = {}

    # Phase 1: RDAP / WHOIS verification — bounded concurrent.
    rdap_sem = asyncio.Semaphore(8)

    # Wire the AS-owner check by default — production callers get it automatically;
    # tests that don't want the network can pass `as_owner=<no-op>` via the callers
    # (attribute / verify_many) once we expose the knob there.
    _as_owner = as_owner if as_owner is not None else _default_as_owner

    async def _verify_one(domain: str):
        async with rdap_sem:
            rec_out: dict = {}
            verdict, signals = await verify(domain, identity, rdap=rdap, whois=whois,
                                             as_owner=_as_owner,
                                             always_check_as_owner=bool(ai),
                                             record_out=rec_out)
            # Attach any keyless-discovery provenance AFTER verify() computed the verdict from
            # registration data — the weight-0.0 signals show why the apex surfaced but never
            # flip a needs_review/no_match into verified. Reuse verify()'s (source,evidence)
            # de-dup key so a duplicate never doubles up.
            disc = (discovery_signals or {}).get(domain) or []
            if disc:
                have = {(s.source, s.evidence) for s in signals}
                signals = [d for d in disc if (d.source, d.evidence) not in have] + signals
            return Candidate(domain=domain, signals=signals, verdict=verdict), dict(rec_out)

    tasks = [asyncio.create_task(_verify_one(d)) for d in unique]
    try:
        for fut in asyncio.as_completed(tasks):
            try:
                cand, rec = await fut
            except Exception:
                continue                                  # one lookup failed — skip it, keep the rest
            out.append(cand)
            records[cand.domain] = rec
            yield {"type": "candidate", **cand.as_dict()}     # fast: deterministic verdict first
    finally:
        for t in tasks:                                   # never orphan siblings if we exit early
            if not t.done():
                t.cancel()

    # Phase 2: AI judge — bounded concurrent (each call does live web research).
    if ai and out:
        yield {"type": "info", "message":
               f"AI judge (primary) researching {len(out)} candidate(s) on the live web…"}
        ai_sem = asyncio.Semaphore(4)

        async def _judge_one(cand: Candidate):
            async with ai_sem:
                await _apply_ai_judge(cand, identity, records.get(cand.domain, {}), ai_invoke)
                return cand

        ai_tasks = [asyncio.create_task(_judge_one(c)) for c in out]
        try:
            for fut in asyncio.as_completed(ai_tasks):
                try:
                    cand = await fut
                except Exception:
                    continue                               # one judge failed — candidate keeps its deterministic verdict
                yield {"type": "candidate", **cand.as_dict()}  # live update with the AI verdict
        finally:
            for t in ai_tasks:                             # never orphan siblings if we exit early
                if not t.done():
                    t.cancel()

    yield {"type": "ranking", "candidates": [c.as_dict() for c in rank(out)]}

    # Cross-candidate clustering (display-only): group candidates that share distinctive
    # infrastructure. Wrapped so a clustering failure never breaks the verify stream, and it
    # NEVER changes a verdict or scope — it only draws lines between candidates.
    if len(out) >= 2:
        try:
            from src.osint import http_client
            from src.osint.attribution_cluster import cluster_candidates
            async with http_client.async_client() as client:
                clusters = await cluster_candidates(out, client, records=records)
            yield {"type": "cluster", "clusters": [c.as_dict() for c in clusters]}
        except Exception as exc:
            log.warning("attribution clustering failed: %s", exc)


async def verify_many(candidates, owner_name: Optional[str] = None, seeds=(), *,
                      rdap: Optional[Rdap] = None, whois: Optional[Whois] = None,
                      as_owner: Optional[AsOwner] = None,
                      ai: bool = False, ai_invoke=None) -> AsyncIterator[dict]:
    """Verify an explicit LIST of candidate domains (pasted or uploaded from a .txt) against
    the identity built from the owner name + seed domains. Streams the same events as
    attribute() — no reverse-WHOIS discovery, so it needs no WhoisXML key."""
    rdap = rdap or _default_rdap
    whois = whois if whois is not None else _default_whois
    seeds = [registrable_domain(s) for s in seeds if s]
    cands = [registrable_domain(c) for c in candidates if c]
    identity, _terms = await _identity_from(owner_name, seeds, rdap=rdap, whois=whois)
    yield {"type": "info", "message": f"verifying {len({c for c in cands if c})} domain(s)"}
    async for ev in _verify_stream(cands, identity, rdap=rdap, whois=whois,
                                   ai=ai, ai_invoke=ai_invoke, as_owner=as_owner):
        yield ev
