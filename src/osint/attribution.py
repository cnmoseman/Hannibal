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
from typing import AsyncIterator, Awaitable, Callable, Optional

from src.osint.active_probe import registrable_domain

log = logging.getLogger(__name__)

# The data model + scoring vocabulary live in a sibling module; imported back
# here (used throughout verification/orchestration) and re-exported so
# src.osint.attribution stays the stable import surface (route, tests).
from src.osint.attribution_model import (
    NEEDS_REVIEW,
    NO_MATCH,
    VERIFIED,
    Candidate,
    CompanyIdentity,
    Signal,
)
# Re-exported for external callers / tests (not referenced in this module):
from src.osint.attribution_model import (  # noqa: F401
    W_DISCOVERY,
    W_EMAIL,
    W_NS_DIRECT,
    _contact_emails,
    _email_domain,
    _is_managed_ns,
    _norm_org,
)
# The candidate-verification half lives in a sibling module; the orchestration
# below drives it, and verify/verify_domain are re-exported so
# src.osint.attribution stays the stable import surface (route, tests).
from src.osint.attribution_verify import (
    AsOwner,
    Rdap,
    Whois,
    _apply_ai_judge,
    _default_as_owner,
    _default_rdap,
    _default_whois,
    _identity_from,
    verify,
)
from src.osint.attribution_verify import (  # noqa: F401
    _parse_whois_kv,
    _parse_whois_record,
    verify_domain,
)

# ── discovery + orchestration ────────────────────────────────────────────────
ReverseWhois = Callable[[str, str], Awaitable[dict]]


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
