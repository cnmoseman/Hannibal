"""Recon run manager (P2.3) — process-local lifecycle for an active recon run.

`start_recon_run` persists the run record (ADR R7, via src.recon.runs, pinned kind='recon') and
registers a process-local `ReconRun`. `drive` wires the pure driver (src.recon.driver.drive_recon)
to the live funnel runners (src.recon.runners) under an injected async `emit`, steps the funnel to
its next seam, and owns the run record's terminal state: it finishes the record 'done' on a clean
completion and 'failed' when a stage runner crashes — the pure driver persists the partial funnel
and re-raises, and the manager catches that here so work is never lost and the record never dangles
in 'running'.

Autonomy and `drive`: under auto-within-scope the driver runs the funnel straight through to
'done' in one `drive` call. Under the approve-* levels the driver pauses at each stage boundary
having run nothing, and because the plan is a pure function of (reached stage, dial level), simply
calling `drive` again re-pauses at the SAME boundary — advancing an approve-level run past a pause
takes an explicit operator-approved advance that runs the one gated stage, which lands in P2.3b.
So in P2.3a `drive` fully carries the auto path (and resumes an auto run interrupted mid-flight,
from the funnel's reached stage); approve-level runs can be started and their pauses reported, but
not yet stepped forward.

Registry policy: the registry holds only runs with pending work. A 'paused' run stays (it is
resumed/advanced later). A terminal run — 'done', or 'failed' from a crashed stage — is pruned.
Retry of a failed run is not a P2.3a feature and the registry is ephemeral anyway (a restart wipes
it); the funnel is persisted, so recovery is a fresh run (or, later, a P2.3b retry that re-registers
from the persisted funnel). The driving caller still holds the returned `ReconRun`, so it can read
the final status and refreshed resume point without a by-id lookup.
"""
from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from src.osint.active_funnel.model import STAGE_ORDER, Funnel, Stage, pipeline_stage
from src.recon.autonomy import (
    DEFAULT_SELECT_TOP_N,
    Autonomy,
    clamp_select_top_n,
    normalize,
)
from src.recon.driver import drive_recon
from src.recon.runners import build_recon_runners
from src.recon.runs import create_recon_run

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]


@dataclass
class ReconRun:
    """Process-local state for one active recon run. `reached` is the furthest funnel stage the
    cohort has passed — the resume point handed back to the driver as `from_stage`."""
    run_id: str
    engagement_id: str
    level: Autonomy
    select_top_n: int
    reached: Stage | None = None
    status: str = "running"   # running | paused | done | failed


class ReconManager:
    """Thread-safe registry of active recon runs (process-local, like autopilot's RunManager)."""

    def __init__(self) -> None:
        self._runs: dict[str, ReconRun] = {}
        self._lock = threading.RLock()

    def register(self, run: ReconRun) -> None:
        with self._lock:
            self._runs[run.run_id] = run

    def get(self, run_id: str) -> ReconRun | None:
        with self._lock:
            return self._runs.get(run_id)

    def remove(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)


# Process-wide singleton.
manager = ReconManager()


def start_recon_run(
    engagement_id: str,
    *,
    target: str,
    autonomy,
    select_top_n: int = DEFAULT_SELECT_TOP_N,
    run_id: str | None = None,
) -> ReconRun:
    """Persist a recon run record (kind='recon') and register a process-local `ReconRun`, returned
    to the caller. The autonomy dial degrades to the safe default on a garbage/absent value
    (never raises), and `select_top_n` is clamped to [1, MAX_SELECT_TOP_N] so an out-of-range cap
    can't defeat the bound on unattended active scanning (ADR R4).

    No time cap is accepted here: the driver has no time bound yet, so persisting one would record
    a limit nothing enforces. A time cap belongs with driver-level enforcement when that lands.

    This does NOT guard against two concurrent runs on one engagement (they would race on the same
    persisted funnel, last-writer-wins). Nothing creates a run in P2.3a — the single-active-run-per-
    engagement rule is enforced at the wiring layer that starts runs (the /ws/recon + start route in
    P2.3b), matching the autopilot engine this parallels."""
    level = normalize(autonomy)
    cap = clamp_select_top_n(select_top_n)
    rid = create_recon_run(engagement_id, target=target, autonomy=level, run_id=run_id)
    run = ReconRun(run_id=rid, engagement_id=engagement_id, level=level, select_top_n=cap)
    manager.register(run)
    return run


async def _default_load_funnel(engagement_id: str) -> Funnel:
    """Load the engagement's funnel off the event loop (load_funnel is blocking sqlite)."""
    from src.osint.active_funnel.store import load_funnel
    return await asyncio.to_thread(load_funnel, engagement_id)


def _reached_stage(funnel: Funnel) -> Stage | None:
    """The run's resume point: the stage the LEAST-advanced ALIVE node has passed. Resuming from
    here re-runs the next stage for every alive node that hasn't passed it yet, so a crash-then-
    retry never strands a lagging node — resuming from the MOST-advanced node would skip the
    laggards (a stage runner only processes `ready_for(stage)`, so a node left behind would never
    get that stage re-run). Dead/eliminated nodes are ignored — they're out of the funnel. None
    when no alive node has passed an active stage (the cohort is still at SEED), which the driver
    treats the same as from_stage=SEED. Retired stages fold onto SELECT so the index math holds."""
    # node.stage is always a Stage (defaults SEED, never None), so pipeline_stage never returns
    # None here — no None-guard needed before the min().
    passed = [pipeline_stage(n.stage) for n in funnel.nodes.values() if n.alive]
    if not passed:
        return None
    least = min(passed, key=STAGE_ORDER.index)
    return None if least is Stage.SEED else least


async def drive(
    run: ReconRun,
    *,
    emit: Emit,
    load_funnel: Callable[[str], Awaitable[Funnel]] = _default_load_funnel,
    build_runners: Callable = build_recon_runners,
    drive_fn: Callable = drive_recon,
    finish: Callable[..., None] | None = None,
    registry: ReconManager = manager,
) -> str:
    """Drive `run`'s funnel from its current `reached` stage to the next seam, streaming the
    driver's wire events through `emit`. Loads the funnel, builds the live runners bound to `emit`,
    and hands them to the pure driver under the run's dial level and SELECT cap.

    On a clean outcome the run's `reached`/`status` are refreshed; a 'paused' run stays live, any
    other (terminal) status finishes the record and prunes the run. On a failure — the funnel load
    or runner wiring, a stage-runner crash, or any other driver exception — the run is marked
    'failed' (state + best-effort record finish), always pruned, and the error is swallowed so the
    caller's task never dies and the registry slot is always freed (a record whose finish itself
    errored is reconciled later rather than crashing the run). A run-terminal
    `recon_done{status:'failed'}` is always emitted on failure: the driver emits a per-stage
    `recon_error` only for a stage-runner crash, so without this a failure in a persist / an event
    emit / the planner would leave the operator's stream silent. Streaming and terminal events both
    go through a guarded emit, so a dropped display socket mid-run never fails an otherwise-good run.
    Returns the outcome: 'done' | 'paused' | 'failed'.

    The funnel loader, runner factory, driver, record-finisher and registry are injected (production
    defaults supplied) so the lifecycle is unit-testable without a DB, network, real funnel, or the
    process-wide registry."""
    if finish is None:
        from src.autopilot.findings import finish_run_record
        finish = finish_run_record

    async def _emit_safe(payload: dict) -> None:
        """Emit, swallowing a send failure (e.g. the WS this run streams to has already dropped). The
        funnel is persisted regardless, so a lost display socket must never fail the run or mask the
        terminal bookkeeping — this wraps BOTH the driver's streaming events and the terminal ones."""
        try:
            await emit(payload)
        except Exception:
            log.debug("recon run %s: emit failed for %s", run.run_id, payload.get("type"),
                      exc_info=True)

    async def _finalize(status: str) -> None:
        """Best-effort finish the record with `status`, then ALWAYS prune the run. A record-finish DB
        error (e.g. a transient sqlite lock on this WSL store) is logged, never raised: the run is
        still pruned so the registry slot is freed and the caller's task survives — drive() never
        lets terminal bookkeeping escape. A row that couldn't be updated is reconciled later."""
        try:
            await asyncio.to_thread(finish, run.run_id, status=status)
        except Exception:
            log.exception("recon run %s: finishing record as '%s' failed", run.run_id, status)
        registry.remove(run.run_id)

    async def _fail() -> str:
        """Emit the run-terminal failure event, then finish+prune the failed run."""
        run.status = "failed"
        await _emit_safe({"type": "recon_done", "status": "failed"})
        await _finalize("failed")
        return "failed"

    # Setup (funnel load + runner wiring) runs inside the failure guarantee too — a failure here is
    # just another path that must leave the operator informed and the record resolved. The runners
    # and driver stream through _emit_safe, so a transport drop mid-run can't be misread as a stage
    # failure: the backend run finishes and persists, and the operator sees the results on reconnect.
    try:
        funnel = await load_funnel(run.engagement_id)
        run_stage, run_select = build_runners(_emit_safe)
    except Exception:
        log.exception("recon run %s failed during setup", run.run_id)
        return await _fail()

    try:
        status = await drive_fn(
            funnel,
            level=run.level,
            run_stage=run_stage,
            run_select=run_select,
            emit=_emit_safe,
            from_stage=run.reached,
            select_top_n=run.select_top_n,
        )
    except Exception:
        # A stage-runner crash: the driver persisted the partial funnel + emitted recon_error, then
        # re-raised. (Other driver exceptions re-raise without that.) Refresh the resume point from
        # the partial progress so a retry continues where the cohort actually crashed, then fail.
        log.exception("recon run %s failed", run.run_id)
        run.reached = _reached_stage(funnel) or run.reached
        return await _fail()

    # Clean outcome: refresh the resume point from the funnel's real progress and record the state.
    # Only a 'paused' run stays registered (it has pending work — the operator-approved advance, or
    # an auto resume, continues it from its reached stage). Any other return value is terminal — the
    # expected 'done', or an unexpected status from a future/misbehaving driver — so finish the
    # record and prune it rather than leaving the row stuck in 'running' and the run registered.
    run.reached = _reached_stage(funnel) or run.reached
    run.status = status
    if status != "paused":
        await _finalize(status)
    return status
