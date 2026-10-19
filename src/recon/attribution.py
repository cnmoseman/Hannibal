"""Owner-attribution phase for the recon engine (P3, ADR R2 + R5).

A recon run's attribution phase surfaces the target's OTHER owned assets — sibling domains
(reverse-WHOIS / cert-SAN / same-NS / ASN co-tenancy) and the ASes registered to the owner — by
running the attribution engine (`src.osint.attribution.attribute`) over the run's seed. The auto
path runs it PASSIVELY: the active favicon fetch, the PTR-sweep and the LLM web-judge are all OFF,
so it sends ZERO traffic to the target and spends no LLM / keyed-API budget — hence it is auto at
every autonomy level and needs no scope gate (ADR R2), exactly like the passive seed.

Its output is scope-EXPANSION candidates, so this phase NEVER touches the funnel or the engagement
scope: scope expansion ALWAYS pauses for operator review (ADR R5). The operator pulls an approved
owned-domain / ASN into scope through the existing Scope Expansion action — not here. The phase just
discovers, streams (each event as a recon_node, stage="attribution"), and persists the candidates so
they land in the recon report and survive a pause/resume.

The attribution runner and the finding persistence are injected (production defaults supplied) so the
phase is unit-testable offline — no network, no DB.
"""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from datetime import UTC

from src.osint.attribution_model import VERIFIED

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]
# (owner_name, seeds, engagement_id) -> stream of attribution events.
AttributionRunner = Callable[[str | None, Sequence[str], str], AsyncIterator[dict]]


async def _default_run_attribution(
    owner_name: str | None, seeds: Sequence[str], engagement_id: str,
) -> AsyncIterator[dict]:
    """Production attribution runner for the auto phase: discovery + verification, audited, and
    strictly PASSIVE. active_favicon / ptr_sweep / ai are OFF — the phase runs at every dial level
    (incl. the cautious approve-each), so it must send no target traffic and spend no LLM / keyed-API
    budget; those richer, active knobs stay an explicit, operator-driven attribution run. Yields the
    engine's events ({type: candidate|asn_candidate|info|ranking})."""
    from src.osint import attribution
    from src.osint.audit_exec import audit_context
    with audit_context(engagement_id, "recon-attribution"):
        async for ev in attribution.attribute(owner_name=owner_name, seeds=list(seeds),
                                               ai=False, active_favicon=False, ptr_sweep=False):
            yield ev


async def attribution_phase(
    engagement_id: str,
    target: str,
    *,
    owner_name: str | None = None,
    seeds: Sequence[str] = (),
    emit: Emit,
    run_attribution: AttributionRunner = _default_run_attribution,
    persist: Callable[[list[dict]], Awaitable[None]] | None = None,
) -> dict:
    """Run attribution, stream what it surfaces, and return a count summary.

    Streams the phase's recon_stage start/done and a recon_node per event, collects the events, and
    hands them to `persist` (best-effort — a persistence error is logged, never sinks the phase).
    Returns {"candidates": <distinct owned-domain candidates>, "owned": <those verified owned>,
    "asns": <distinct ASN candidates>}; counts are over DISTINCT domains/ASNs, not raw events, so a
    candidate re-emitted with an updated verdict isn't double-counted.

    This phase does NOT modify the funnel or scope — its output is for operator review and scope
    expansion (ADR R5). An attribution-runner error propagates to the caller (the run manager), which
    fails the run: a half-gathered attribution pass is not a trustworthy candidate set."""
    await emit({"type": "recon_stage", "event": "start", "stage": "attribution"})
    events: list[dict] = []
    # Distinct tallies: the engine emits a candidate twice when an AI verdict updates it (ai is OFF
    # on the auto path, but count defensively), and the same ASN could surface via two pivot terms.
    owned: set[str] = set()
    candidates: set[str] = set()
    asns: set[str] = set()
    async for ev in run_attribution(owner_name, seeds, engagement_id):
        events.append(ev)
        # Keep the node's type="recon_node" identity (an attribution event carries its OWN "type",
        # which a bare **ev spread would clobber — unlike a seed finding) and carry the attribution
        # subtype as "kind", spreading the rest of the payload flat for the operator view.
        etype = ev.get("type")
        await emit({"type": "recon_node", "stage": "attribution", "kind": etype,
                    **{k: v for k, v in ev.items() if k != "type"}})
        if etype == "candidate":
            domain = ev.get("domain")
            if domain:
                candidates.add(domain)
                if ev.get("verdict") == VERIFIED:
                    owned.add(domain)
        elif etype == "asn_candidate":
            asn = ev.get("asn")
            if asn:
                asns.add(str(asn))

    if persist is not None:
        try:
            await persist(events)
        except Exception:  # pragma: no cover - persistence is a report nicety, never fail the phase
            log.exception("recon run %s: persisting attribution candidates failed", engagement_id)

    summary = {"candidates": len(candidates), "owned": len(owned), "asns": len(asns)}
    await emit({"type": "recon_stage", "event": "done", "stage": "attribution", **summary})
    return summary


def _has_candidates(events: list[dict]) -> bool:
    """True if the pass surfaced anything worth persisting — an owned-domain candidate or an ASN
    candidate. Discovery `info`/`ranking`-only passes write no row (nothing to review)."""
    return any(ev.get("type") in ("candidate", "asn_candidate") for ev in events)


def _record_attribution_run(engagement_id: str, target: str, events: list[dict]) -> None:
    """Persist the recon attribution phase as a completed osint_runs row (mode='attribution'), so the
    recon report reads the candidates the same way it reads the passive sweep. Blocking sqlite — call
    off the event loop."""
    import json
    from datetime import datetime

    from src.database import get_conn
    now = datetime.now(UTC).isoformat()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO osint_runs "
            "(engagement_id, target, mode, status, findings_json, started_at, finished_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (engagement_id, target, "attribution", "complete", json.dumps(events), now, now),
        )


async def run_attribution_phase(engagement_id: str, target: str, *, emit: Emit) -> dict:
    """Production attribution phase the run manager calls: run `attribution_phase` seeded from the
    run's target (no owner name in a bare recon run — the keyless cert-SAN / same-NS / ASN feeders and
    verification still run on the seed), persisting any candidates to osint_runs. The blocking sqlite
    touch runs off the event loop; an empty pass writes no row (nothing to review)."""
    import asyncio

    async def _persist(events: list[dict]) -> None:
        if _has_candidates(events):
            await asyncio.to_thread(_record_attribution_run, engagement_id, target, events)

    return await attribution_phase(engagement_id, target, seeds=[target], emit=emit, persist=_persist)
