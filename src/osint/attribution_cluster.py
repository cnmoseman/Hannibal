"""Cross-candidate clustering for the attribution engine (display-only).

A post-verify pass that GROUPS already-verified candidates by shared *distinctive*
infrastructure — the same self-hosted nameserver apex, the same (non-cloud) ASN, or a
certificate that names both of them. It answers "these five domains look like one
estate" without ever changing a candidate's verdict and without touching engagement
scope. The verdict engine (attribution.py) owns truth; this only draws lines between
candidates the operator already has in front of them.

Guard-rails that keep the grouping honest:
  * Passive only — every network call goes through the existing passive helpers
    (`passive._doh`, `passive._asn_for_ip`, `passive._ct_crtsh`); a candidate is never
    contacted directly.
  * Noise suppression — managed/third-party nameservers (Cloudflare/Route53/…), cloud &
    CDN ASNs, and shared-cert apexes (cloudflaressl, herokuapp, …) form NO links; they
    co-locate thousands of unrelated domains.
  * Fan-out guard — a single value shared by more than `_MAX_FANOUT` candidates in the
    batch is treated as shared infrastructure, not a real link.
  * Two-signal rule — a cluster needs ≥2 INDEPENDENT shared signals between members; a
    single shared value never clusters (that is corroboration, not identity).

NOTE ON CERTS: crt.sh's list JSON (what `passive._ct_crtsh` returns) does NOT carry the
subject `O=` (OV/EV Organization) string — reading it would require a per-cert `?id=`
fetch the existing helper does not do. So the "cert" family here is built from distinctive
co-occurring SAN apexes (a cert that names both candidates, or names a third apex both
candidates' certs share), which the existing helper DOES expose via `name_value`.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from itertools import combinations
from typing import Iterable, Optional

from src.osint import passive
from src.osint.active_probe import registrable_domain
from src.osint.attribution import Candidate, _is_managed_ns

log = logging.getLogger(__name__)

# ── tuning constants ──────────────────────────────────────────────────────────
# A distinctive value shared by MORE than this many candidates in the batch is treated as
# shared infrastructure (a common parking NS, a big host's ASN that slipped the denylist,
# a wildcard CDN cert) and forms no edges. Chosen as a plain absolute cap rather than a
# fraction of the batch: a fraction (e.g. >40%) over-suppresses small batches — with 3
# candidates it would kill any value shared by 2, so nothing could ever cluster.
_MAX_FANOUT = 8

# Concurrency cap for the per-candidate enrichment fan-out (DoH + Cymru + crt.sh).
_MAX_CONCURRENCY = 8

# ── noise denylists ───────────────────────────────────────────────────────────
# Cloud / CDN / mass-hosting ASNs — being co-hosted here says nothing about ownership.
# Matched by number OR by a token in the Cymru org string, so an unlisted regional POP of
# a known provider is still caught by name.
_NOISE_ASNS: frozenset[str] = frozenset({
    "13335",                       # Cloudflare
    "16509", "14618", "8987",      # Amazon / AWS
    "15169", "19527", "396982",    # Google / GCP
    "8075", "8068", "8069",        # Microsoft / Azure
    "20940", "16625", "12222",     # Akamai
    "54113", "394192",             # Fastly
    "14061", "393406",             # DigitalOcean
    "16276",                       # OVH
    "24940",                       # Hetzner
    "63949", "48282",              # Linode / Akamai-Linode
    "26496", "20738",              # GoDaddy
    "22612",                       # Namecheap / Namecheap Hosting
    "13238",                       # Yandex Cloud
    "51167",                       # Contabo
})
_NOISE_ASN_TOKENS: tuple[str, ...] = (
    "amazon", "aws", "google", "microsoft", "azure", "cloudflare", "akamai", "fastly",
    "digitalocean", "digital ocean", "ovh", "hetzner", "linode", "godaddy", "namecheap",
    "gcore", "g-core", "leaseweb", "contabo", "vultr", "oracle cloud", "alibaba",
    "tencent", "cloudfront", "unified layer", "automattic", "hosting", "cdn",
)
# Cert SAN apexes that belong to shared platforms / CDNs — a co-occurring name here is the
# platform's, not a link between two owners.
_CERT_NOISE_APEXES: frozenset[str] = frozenset({
    "cloudflaressl.com", "cloudflare.com", "sni.cloudflaressl.com", "amazonaws.com",
    "cloudfront.net", "herokuapp.com", "herokudns.com", "herokussl.com",
    "azurewebsites.net", "azureedge.net", "trafficmanager.net", "googleusercontent.com",
    "appspot.com", "netlify.app", "netlify.com", "vercel.app", "vercel-dns.com",
    "github.io", "githubusercontent.com", "wordpress.com", "wpengine.com",
    "akamaized.net", "akamaihd.net", "fastly.net", "fastlylb.net", "sendgrid.net",
    "letsencrypt.org", "pantheonsite.io", "readthedocs.io", "myshopify.com",
    "squarespace.com", "wixsite.com", "web.app", "firebaseapp.com",
})

# Signal families.
_FAM_NS = "ns"
_FAM_ASN = "asn"
_FAM_PREFIX = "prefix"      # tighter than _FAM_ASN — same /24 = same customer, not same host provider
_FAM_CERT = "cert"


# ── data model ────────────────────────────────────────────────────────────────
@dataclass
class Cluster:
    """A display-only grouping of candidates that share ≥2 independent distinctive signals.
    Carries NO verdict — the members keep whatever verdict attribution.py assigned them."""
    members: list[str]
    shared: list[dict] = field(default_factory=list)   # [{"family": ..., "value": ...}]
    confidence: float = 0.0

    def as_dict(self) -> dict:
        return {"members": self.members, "shared": self.shared, "confidence": self.confidence}


# ── signal extraction ─────────────────────────────────────────────────────────
def _add(values: set[tuple[str, str]], family: str, value: str) -> None:
    v = (value or "").strip().lower().rstrip(".")
    if v:
        values.add((family, v))


def _is_noise_asn(asn: str, org: str) -> bool:
    if asn and asn.lstrip("AS").strip() in _NOISE_ASNS:
        return True
    o = (org or "").lower()
    return any(tok in o for tok in _NOISE_ASN_TOKENS)


async def _extract(cand: Candidate, client, rec: Optional[dict]) -> set[tuple[str, str]]:
    """Distinctive-signal VALUES for one candidate, each tagged with its family. Reads the
    record already gathered during verify where possible (nameservers) and enriches passively
    for the rest (DoH NS fallback, resolved-IP ASN, crt.sh SAN co-occurrence). Never raises
    per-source: an outage in one family just yields fewer values."""
    own = registrable_domain(cand.domain)
    values: set[tuple[str, str]] = set()

    # 1. Nameserver apexes (non-managed). Prefer the NS already in the verify record; when it
    #    was empty/redacted, enrich via passive DoH NS lookup.
    ns_list = list((rec or {}).get("nameservers") or [])
    if not ns_list:
        try:
            ns_list = await passive._doh(client, cand.domain, "NS")
        except Exception as exc:
            log.debug("cluster: DoH NS lookup failed for %s: %s", cand.domain, exc)
            ns_list = []
    for ns in ns_list:
        if _is_managed_ns(ns):
            continue
        apex = registrable_domain(ns)
        if apex and apex != own:
            _add(values, _FAM_NS, apex)

    # 2. Resolved-IP ASN + RIR org-handle (one value per ASN so a single shared ASN can't
    #    masquerade as two independent edges). Cloud/CDN ASNs are suppressed.
    try:
        ips = await passive._doh(client, cand.domain, "A")
    except Exception as exc:
        log.debug("cluster: DoH A lookup failed for %s: %s", cand.domain, exc)
        ips = []
    if ips:
        try:
            info = await passive._asn_for_ip(client, ips[0])
        except Exception as exc:
            log.debug("cluster: ASN lookup failed for %s: %s", cand.domain, exc)
            info = {}
        asn = str(info.get("asn") or "")
        org = str(info.get("org") or "")
        if asn and not _is_noise_asn(asn, org):
            _add(values, _FAM_ASN, f"AS{asn.lstrip('AS')} {org}".strip())
            # Prefix-membership: candidates in the same routed prefix are much more
            # likely one estate than candidates sharing only an AS (a large AS can
            # host thousands of unrelated customers). Emitted only when the AS
            # itself passed the CDN/hosting-noise filter, so shared CDN prefixes
            # never seed a false cluster.
            prefix = str(info.get("prefix") or "").strip()
            if prefix:
                _add(values, _FAM_PREFIX, prefix)

    # 3. Cert SAN co-occurrence via crt.sh. name_value carries every SAN on each matching
    #    cert, so a cert naming both this candidate and another apex surfaces that apex here.
    try:
        _status, names, _certs = await passive._ct_crtsh(client, own)
    except Exception as exc:
        log.debug("cluster: crt.sh lookup failed for %s: %s", cand.domain, exc)
        names = set()
    for n in names or ():
        apex = registrable_domain((n or "").lstrip("*").lstrip("."))
        if apex and apex != own and apex not in _CERT_NOISE_APEXES:
            _add(values, _FAM_CERT, apex)

    return values


# ── clustering ────────────────────────────────────────────────────────────────
class _DSU:
    """Tiny union-find over candidate domains."""

    def __init__(self, items: Iterable[str]) -> None:
        self._parent = {i: i for i in items}

    def find(self, x: str) -> str:
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]
            x = self._parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self._parent[ra] = rb


def _confidence(shared: list[tuple[str, str]]) -> float:
    """Confidence from how much independent evidence backs the cluster: a 0.5 floor (it
    already cleared the ≥2-independent-signals bar to exist), +0.1 per distinct shared value
    and +0.1 for each family beyond the first, capped at 0.95. So 2 values / 2 families → 0.8,
    3 values / 3 families → 0.95."""
    n_values = len(shared)
    n_families = len({fam for fam, _ in shared})
    return round(min(0.95, 0.5 + 0.10 * n_values + 0.10 * max(0, n_families - 1)), 2)


def _build_clusters(per_candidate: dict[str, set[tuple[str, str]]]) -> list[Cluster]:
    """Pure graph step: from {domain -> {(family, value)}} build the shared-value index,
    drop over-shared (fan-out) values, connect candidate PAIRS that share ≥2 independent
    signals, and emit each connected component of ≥2 members as a Cluster."""
    # Index each distinctive value to the candidates carrying it.
    index: dict[tuple[str, str], set[str]] = {}
    for domain, values in per_candidate.items():
        for fv in values:
            index.setdefault(fv, set()).add(domain)

    # Per unordered pair, the distinctive values they SHARE — after fan-out suppression.
    pair_shared: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for fv, doms in index.items():
        if len(doms) < 2 or len(doms) > _MAX_FANOUT:
            continue                       # unique (no edge) or shared-infra noise
        for a, b in combinations(sorted(doms), 2):
            pair_shared.setdefault((a, b), []).append(fv)

    # A pair is a strong edge when it shares ≥2 INDEPENDENT signals. Every shared item is a
    # distinct (family, value) tuple, so two of them are independent by definition (different
    # family, or — same family — a different value); the count is simply len(shared).
    dsu = _DSU(per_candidate.keys())
    strong: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for pair, shared in pair_shared.items():
        if len(shared) >= 2:
            strong[pair] = shared
            dsu.union(pair[0], pair[1])

    # Gather members + the union of shared signals per connected component.
    members: dict[str, list[str]] = {}
    shared_by_root: dict[str, set[tuple[str, str]]] = {}
    for (a, b), shared in strong.items():
        root = dsu.find(a)
        shared_by_root.setdefault(root, set()).update(shared)
    for domain in per_candidate:
        root = dsu.find(domain)
        if root in shared_by_root:          # only roots that took part in a strong edge
            members.setdefault(root, []).append(domain)

    clusters: list[Cluster] = []
    for root, mem in members.items():
        if len(mem) < 2:
            continue
        shared = sorted(shared_by_root.get(root, set()))
        clusters.append(Cluster(
            members=sorted(mem),
            shared=[{"family": fam, "value": val} for fam, val in shared],
            confidence=_confidence(shared),
        ))
    # Strongest / largest first for display.
    clusters.sort(key=lambda c: (-c.confidence, -len(c.members)))
    return clusters


# ── public API ────────────────────────────────────────────────────────────────
async def cluster_candidates(candidates: list[Candidate], client, *,
                             records: Optional[dict[str, dict]] = None) -> list[Cluster]:
    """Group verified candidates by shared distinctive infrastructure. DISPLAY-ONLY:
    returns the groupings and mutates nothing — no candidate.verdict, no engagement scope.

    `client` is a shared httpx-shaped client (all passive network rides on it). `records`
    is the {domain -> verify record} map gathered upstream, used to read nameservers without
    a re-fetch; when a candidate has no record NS, they are enriched via passive DoH.
    """
    cands = [c for c in candidates if c and c.domain]
    if len(cands) < 2:
        return []
    records = records or {}

    sem = asyncio.Semaphore(_MAX_CONCURRENCY)

    async def _one(cand: Candidate) -> tuple[str, set[tuple[str, str]]]:
        async with sem:
            try:
                vals = await _extract(cand, client, records.get(cand.domain))
            except Exception as exc:      # belt-and-suspenders; _extract already guards per-source
                log.debug("cluster: extraction failed for %s: %s", cand.domain, exc)
                vals = set()
            return cand.domain, vals

    pairs = await asyncio.gather(*(_one(c) for c in cands))
    per_candidate = {domain: vals for domain, vals in pairs}
    return _build_clusters(per_candidate)
