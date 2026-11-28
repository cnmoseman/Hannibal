"""Recon run lifecycle plumbing — the helpers shared by the run manager's drive / advance / halt.

Split out of src.recon.manager (which re-exports these and owns the public lifecycle + the
process-wide registry) to keep that module small. Here: loading the funnel and deriving the resume
point, the guarded emit, the terminal bookkeeping (`_finalize` / `_fail` / `_capped`), the run-cap
wrapper (`_with_caps`, ADR R6), the passive FRONT phase (`_seed_if_fresh`) and the shared
"run the pure driver, then apply the outcome" step (`_drive_loaded`). Every function takes the
registry and the record-finisher explicitly — nothing here touches the process-wide singleton.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable

from src.osint.active_funnel.model import STAGE_ORDER, Funnel, Stage, pipeline_stage
from src.osint.audit_exec import call_observer
from src.recon.caps import CapExceeded
from src.recon.driver import _default_persist
from src.recon.registry import ReconManager, ReconRun

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]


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


def _resolve_finish(finish: Callable[..., None] | None) -> Callable[..., None]:
    if finish is not None:
        return finish
    from src.autopilot.findings import finish_run_record
    return finish_run_record


def _guarded_emit(emit: Emit, run: ReconRun) -> Emit:
    """Wrap `emit` so a send failure (e.g. the WS this run streams to has already dropped) is
    swallowed + logged. The funnel is persisted regardless, so a lost display socket must never fail
    a run or mask terminal bookkeeping — used for BOTH streaming and terminal events.

    Also bumps the run's `last_activity` on every frame: this is the signal the TTL reaper reads to
    tell a live run (which emits per node/stage, so it keeps refreshing) from an abandoned one. It is
    set BEFORE the send so a dropped socket (which raises) still counts as a sign the run is driving."""
    async def _emit_safe(payload: dict) -> None:
        run.last_activity = time.monotonic()
        try:
            await emit(payload)
        except Exception:
            log.debug("recon run %s: emit failed for %s", run.run_id, payload.get("type"), exc_info=True)
    return _emit_safe


async def _finalize(run: ReconRun, status: str, *, finish: Callable[..., None],
                    registry: ReconManager) -> None:
    """Best-effort finish the record with `status`, then ALWAYS prune the run. A record-finish DB
    error (e.g. a transient sqlite lock on this WSL store) is logged, never raised: the run is still
    pruned so the registry slot is freed and the caller's task survives — terminal bookkeeping never
    escapes. A row that couldn't be updated is reconciled later.

    The prune is in a `finally` so it runs even if the finish await is interrupted by task
    cancellation (CancelledError is a BaseException the `except Exception` wouldn't catch): a 'halt'
    that cancels the drive task mid-finish must not leave the just-completed run registered, or
    halt()'s is-gone guard would wrongly proceed to flip a 'done' record to 'halted' and double-emit a
    terminal event. The finish runs in a worker thread, so the cancellation abandons the await but the
    row still lands; pruning here keeps the registry consistent with that."""
    try:
        await asyncio.to_thread(finish, run.run_id, status=status)
    except Exception:
        log.exception("recon run %s: finishing record as '%s' failed", run.run_id, status)
    finally:
        registry.remove(run.run_id)


async def _fail(run: ReconRun, emit_safe: Emit, *, finish: Callable[..., None],
                registry: ReconManager) -> str:
    """Mark the run failed, always emit the run-terminal `recon_done{status:'failed'}` (the driver
    emits a per-stage `recon_error` only for a stage-runner crash, so without this a failure in a
    persist / an event emit / the planner would leave the operator's stream silent), then
    finish+prune. Shared terminal-failure path for both drive() and advance()."""
    run.status = "failed"
    await emit_safe({"type": "recon_done", "status": "failed"})
    await _finalize(run, "failed", finish=finish, registry=registry)
    return "failed"


async def _capped(run: ReconRun, exc: CapExceeded, emit_safe: Emit, *,
                  finish: Callable[..., None], registry: ReconManager) -> str:
    """End a run that hit a stop/budget cap (ADR R6): mark it 'capped', emit the run-terminal
    `recon_done{status:'capped', cap, detail}` so the operator sees WHICH cap, finish the record as
    'capped:<cap>' and prune. The funnel is left exactly as a Halt leaves it — progress persisted per
    completed stage stays for a later run. No-ops (like halt) if the run already finished + pruned
    itself while the deadline was firing, so a just-written 'done' is never flipped to 'capped'."""
    if registry.get(run.run_id) is None:
        return run.status
    log.warning("recon run %s capped (%s): %s", run.run_id, exc.cap, exc.detail)
    run.status = "capped"
    run.cap = exc.cap
    await emit_safe({"type": "recon_done", "status": "capped", "cap": exc.cap, "detail": exc.detail})
    await _finalize(run, f"capped:{exc.cap}", finish=finish, registry=registry)
    return "capped"


async def _with_caps(run: ReconRun, body: Callable[[], Awaitable[str]], *, emit_safe: Emit,
                     finish: Callable[..., None], registry: ReconManager) -> str:
    """Run a drive/advance `body` under the run's caps. The time cap counts only time spent inside
    these calls (driving) — the tracker's clock runs from here until the body returns, so time a run
    sits paused awaiting the operator is never charged. It is enforced as a deadline on the whole
    body: when it fires the in-flight work is CANCELLED — the same asyncio cancellation a Halt
    delivers, so a stage runner's child process is torn down the same way — and the run ends
    'capped'. A CapExceeded raised from inside (the driver's pre-stage guard, or the stage runners'
    per-event meter) ends it the same way. A run already out of time is capped before any work."""
    tracker = run.tracker
    remaining = tracker.remaining_secs()
    if remaining <= 0:
        return await _capped(run, tracker.time_exceeded(), emit_safe, finish=finish, registry=registry)
    tracker.begin()
    try:
        async with asyncio.timeout(remaining) as deadline:
            return await body()
    except CapExceeded as exc:
        return await _capped(run, exc, emit_safe, finish=finish, registry=registry)
    except TimeoutError:
        if not deadline.expired():
            raise   # not our deadline — never mislabel a foreign timeout as a cap
        return await _capped(run, tracker.time_exceeded(), emit_safe, finish=finish, registry=registry)
    finally:
        tracker.end()   # paused / terminal / cancelled (Halt): the clock stops either way


async def _drive_loaded(
    run: ReconRun,
    funnel: Funnel,
    run_stage: Callable,
    run_select: Callable,
    *,
    emit_safe: Emit,
    drive_fn: Callable,
    persist: Callable[[Funnel], Awaitable[None]] = _default_persist,
    finish: Callable[..., None],
    registry: ReconManager,
) -> str:
    """Run the pure driver over an ALREADY-loaded funnel + built runners, then apply the terminal
    bookkeeping. Shared by `drive` (a fresh/auto run) and `advance` (after it has stepped one stage),
    so the driver call + outcome handling live in one place and `advance` needn't reload+rebuild what
    it just persisted — which would also risk marking a just-succeeded stage's run 'failed' on a
    transient reload error. `persist` is forwarded to the driver so a caller's injected persist seam
    covers the continued stages too. Returns 'done' | 'paused' | 'failed' (or any driver status)."""
    try:
        status = await drive_fn(
            funnel,
            level=run.level,
            run_stage=run_stage,
            run_select=run_select,
            emit=emit_safe,
            from_stage=run.reached,
            select_top_n=run.select_top_n,
            persist=persist,
            guard=run.tracker.check_stage,
            probed=run.probed,
        )
    except CapExceeded:
        # A run cap tripped (pre-stage guard, or mid-stage — the driver already persisted the partial
        # funnel). Not a failure: refresh the resume point and let _with_caps end the run 'capped'.
        run.reached = _reached_stage(funnel) or run.reached
        raise
    except Exception:
        # A stage-runner crash: the driver persisted the partial funnel + emitted recon_error, then
        # re-raised. (Other driver exceptions re-raise without that.) Set the resume point to the
        # least-advanced alive node so a retry re-runs the crashed stage for any laggard, then fail.
        log.exception("recon run %s failed", run.run_id)
        run.reached = _reached_stage(funnel) or run.reached
        return await _fail(run, emit_safe, finish=finish, registry=registry)

    run.reached = _reached_stage(funnel) or run.reached
    run.status = status
    if status != "paused":
        # Terminal. The driver emits recon_done only for its own 'done', so emit a terminal event
        # here for any OTHER terminal status (an unexpected one from a future/misbehaving driver) to
        # keep the operator's stream from going silent, without double-emitting on 'done'. Then
        # finish the record and prune.
        if status != "done":
            await emit_safe({"type": "recon_done", "status": status})
        await _finalize(run, status, finish=finish, registry=registry)
    return status


async def _seed_if_fresh(run: ReconRun, funnel: Funnel, *, emit_safe: Emit,
                         seed_phase: Callable, attr_phase: Callable) -> None:
    """Run the fresh-run FRONT phase — passive-OSINT seed THEN owner-attribution — iff this run
    hasn't seeded AND the funnel holds no alive cohort: a fresh run, or one on a stale all-DEAD
    funnel, but NOT a manual/alive-pre-seeded one (which the operator supplied, so it's used as-is).
    `run.seeded` is set once the seed runs so a resume never re-sweeps, even a 0-seed run (no alive
    nodes) the alive-check alone couldn't tell from a fresh run on a dead cohort.

    The passive seed (ADR R2 — no target contact, auto at every dial level, no scope gate) seeds the
    active cohort; a seed failure RAISES for the caller to fail the run (a half-gathered sweep is not
    a usable cohort). Attribution then runs as part of the same FRONT phase (also passive/R2): it
    surfaces sibling owned-domains + owner ASNs as scope-EXPANSION candidates for operator review and
    the recon report, and NEVER touches the funnel or scope (ADR R5 — the operator expands
    separately). It is BEST-EFFORT: unlike the seed it is enrichment, not the cohort, so a failure is
    logged and the run continues; it runs after `run.seeded` is set so it too runs exactly once.
    Shared by drive() and advance() so discovery happens at whichever entry point first touches a
    fresh run, not only start-then-advance."""
    if not run.seeded and not any(n.alive for n in funnel.nodes.values()):
        # Passive external-API budget (ADR R6): every audited API call / tool spawn the FRONT phase
        # makes is counted by the run's tracker, and refused once the budget is spent. The tools may
        # swallow a refusal, so the budget is re-checked when each phase returns — CapExceeded then
        # propagates to _with_caps, which ends the run 'capped' (cap 'api_calls').
        with call_observer(run.tracker.note_api_call):
            await seed_phase(run.engagement_id, run.target, funnel, emit=emit_safe)
            run.seeded = True
            run.tracker.check_api_budget(saved_hosts=sum(1 for n in funnel.nodes.values() if n.alive))
            try:
                await attr_phase(run.engagement_id, run.target, emit=emit_safe)
            except CapExceeded:
                raise
            except Exception:
                log.exception("recon run %s: attribution enrichment failed (continuing)", run.run_id)
            run.tracker.check_api_budget()
