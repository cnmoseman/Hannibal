"""Passive-OSINT seed phase for the recon engine (P3, ADR R2).

The recon run's FRONT phase, before the active funnel: run passive OSINT (crt.sh, theHarvester,
SEC/EDGAR, ARIN, breach, reverse-WHOIS) — which sends ZERO traffic to the target, so it is auto at
every autonomy level and needs no scope gate — then seed the funnel's SEED cohort from the hosts
and IPs those findings surfaced (reusing active_funnel.seed.surface_from_events), eliminating any
out-of-scope seed up front so the active funnel never sends it a packet (R2/R5).

Passive findings stream to the operator as recon_node events (stage="passive") between the phase's
recon_stage start/done, and are handed to an injected `persist` (for the run record / recon report).
The passive runner and the finding persistence are injected (production defaults supplied) so the
phase is unit-testable offline.
"""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable

from src.osint.active_funnel.model import Funnel, Stage
from src.osint.active_funnel.scope import ScopeGate
from src.osint.active_funnel.seed import surface_from_events

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]
PassiveRunner = Callable[[str, str], AsyncIterator[dict]]


async def _default_run_passive(target: str, engagement_id: str) -> AsyncIterator[dict]:
    """Production passive runner for the auto seed: the host-discovery passive sweep (crt.sh,
    theHarvester, SEC/EDGAR, ARIN, DNS — no target contact), audited. LLM web-recon and SerpAPI are
    OFF here: the auto seed runs at every dial level (incl. the cautious approve-each), so it must
    not silently spend LLM / keyed-API budget — those richer passive sources are an explicit,
    operator-driven OSINT run. Yields each check's finding dict ({"check": ..., "data": {...}})."""
    from src.osint import passive
    from src.osint.audit_exec import audit_context
    with audit_context(engagement_id, "recon-passive"):
        async for finding in passive.run_passive(target, ai_recon_enabled=False, use_serpapi=False):
            yield finding


async def passive_seed(
    engagement_id: str,
    target: str,
    funnel: Funnel,
    scope_json,
    *,
    emit: Emit,
    run_passive: PassiveRunner = _default_run_passive,
    persist: Callable[[list[dict]], Awaitable[None]] | None = None,
) -> int:
    """Run passive OSINT, seed the funnel from what it surfaces, and return the count seeded.

    Streams the phase's recon_stage start/done and a recon_node per finding, collects the finding
    events, hands them to `persist` (best-effort — a persistence error is logged, never sinks the
    seed), then seeds the funnel (surface_from_events → funnel.seed) and scope-gates the result: a
    passive source can surface a host the engagement doesn't own, so an out-of-scope seed is
    eliminated at SEED here and the active funnel never touches it. A passive-runner error
    propagates to the caller (the run manager), which fails the run — a half-gathered passive pass
    is not a usable seed."""
    await emit({"type": "recon_stage", "event": "start", "stage": "passive"})
    events: list[dict] = []
    async for finding in run_passive(target, engagement_id):
        events.append(finding)
        # Spread the finding payload FIRST, then set the framing keys, so a finding that happens to
        # carry its own "type"/"stage" can't clobber the recon_node envelope (mirrors attribution_phase).
        await emit({**finding, "type": "recon_node", "stage": "passive"})

    if persist is not None:
        try:
            await persist(events)
        except Exception:  # pragma: no cover - persistence is a report nicety, never fail the seed
            log.exception("recon run %s: persisting passive findings failed", engagement_id)

    hosts, ips, _private = surface_from_events(events)
    funnel.seed(hosts, ips)
    gate = ScopeGate.from_engagement(scope_json, target)
    for node in funnel.nodes.values():
        if node.alive and node.stage is Stage.SEED and not gate.allows(node.value):
            node.eliminate(Stage.SEED, "out of scope")
    # Report the count of hosts/IPs THIS sweep surfaced that are alive in-scope (the cohort that
    # actually enters the active funnel) — scoped to the seeded values, not every alive node, so the
    # number is right even if the funnel already held nodes and never counts out-of-scope drops.
    # funnel.seed() keys nodes by (value).strip().lower() (active_funnel/model.py), so the lookup
    # must normalize identically — otherwise a mixed-case/whitespaced surfaced host (e.g.
    # 'WWW.Example.com') misses its lowercased node and the reported count undercounts the cohort.
    seeded_values = {(v or "").strip().lower() for v in (set(hosts) | set(ips))}
    in_scope = sum(1 for v in seeded_values
                   if (node := funnel.nodes.get(v)) is not None and node.alive)
    await emit({"type": "recon_stage", "event": "done", "stage": "passive", "seeded": in_scope})
    return in_scope


def _load_scope_json(engagement_id: str):
    """Load the engagement's parsed scope_json (or {} if missing/empty). Blocking sqlite."""
    import json

    from src.database import get_conn
    with get_conn() as conn:
        row = conn.execute(
            "SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if not row or not row["scope_json"]:
        return {}
    sj = row["scope_json"]
    return json.loads(sj) if isinstance(sj, str) else sj


def _record_passive_run(engagement_id: str, target: str, events: list[dict]) -> None:
    """Persist the recon passive phase as a completed osint_runs row (mode='passive'), so the recon
    report + a funnel re-seed read the same findings any manual passive run would have written. A thin
    seam over the shared recon->osint_runs writer (kept as its own function so tests can stub it).
    Blocking sqlite — call off the event loop."""
    from src.recon.runs import record_recon_osint_run
    record_recon_osint_run(engagement_id, target, "passive", events)


async def run_passive_seed(engagement_id: str, target: str, funnel: Funnel, *, emit: Emit) -> int:
    """Production passive-seed phase the run manager calls as a fresh run's FRONT phase: load the
    engagement scope and run `passive_seed`, persisting the findings to osint_runs. Both blocking
    sqlite touches run off the event loop."""
    import asyncio

    scope_json = await asyncio.to_thread(_load_scope_json, engagement_id)

    async def _persist(events: list[dict]) -> None:
        # Don't inject an empty 'complete' passive run into the engagement's OSINT history/report
        # when the sweep surfaced nothing — the recon run record + the recon_stage done{seeded}
        # event already record that a passive pass ran.
        if events:
            await asyncio.to_thread(_record_passive_run, engagement_id, target, events)

    added = await passive_seed(engagement_id, target, funnel, scope_json, emit=emit, persist=_persist)
    # Persist the seeded cohort so a run that pauses before the first active stage (approve levels)
    # keeps its seed across a reload/resume — drive_recon runs nothing on that pause.
    from src.osint.active_funnel.store import save_funnel
    await asyncio.to_thread(save_funnel, funnel)
    return added
