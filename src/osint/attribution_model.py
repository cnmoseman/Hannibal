"""Attribution data model + scoring vocabulary.

The verdict constants, per-signal weights, the privacy/freemail/managed-NS token
sets, the Signal / Candidate / CompanyIdentity dataclasses, and the org/email
normalization + matching helpers — the shared vocabulary that both the
verification and the discovery/orchestration halves of the attribution engine
build on.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from src.osint.active_probe import registrable_domain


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


