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
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from src.osint.active_funnel.model import (
    STAGE_ORDER,
    Funnel,
    Stage,
    next_stage,
    pipeline_stage,
)
from src.recon.attribution import run_attribution_phase
from src.recon.autonomy import (
    DEFAULT_SELECT_TOP_N,
    Autonomy,
    clamp_select_top_n,
    normalize,
    select_auto,
)
from src.recon.driver import _default_persist, drive_recon, run_stage_live
from src.recon.runners import build_recon_runners, stream_select
from src.recon.runs import create_recon_run
from src.recon.seed import run_passive_seed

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
    target: str = ""          # operator-named target; drives the passive-seed FRONT phase
    reached: Stage | None = None
    status: str = "running"   # running | paused | done | failed | halted | expired
    seeded: bool = False      # passive FRONT phase has run — don't re-sweep on resume (even if 0 seeded)
    passive_only: bool = False  # ReconRunner "autonomous passive" mode: run the passive FRONT phase
                                # (seed + attribution) and finish — NEVER enter the active funnel (R2)
    # Monotonic timestamp of the last sign of life (creation, then every emitted frame). The TTL
    # reaper uses it to tell a live run — which bumps this on each node/stage emit, so it stays well
    # inside the TTL — from an abandoned one (POSTed-never-driven, or a dropped socket) that goes cold.
    last_activity: float = field(default_factory=time.monotonic)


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

    def active_for(self, engagement_id: str) -> ReconRun | None:
        """The registered run for `engagement_id`, or None. Terminal runs are pruned on completion,
        so any registered run is still active (running/paused). The funnel is per-engagement, so the
        start route uses this to refuse a second concurrent run that would race on the same funnel."""
        with self._lock:
            return next((r for r in self._runs.values() if r.engagement_id == engagement_id), None)

    def register_exclusive(self, run: ReconRun) -> ReconRun | None:
        """ATOMICALLY register `run` iff no run is active for its engagement. Returns None on success
        (registered); on contention returns the EXISTING active run WITHOUT registering `run` — so
        the caller names a real, registered run in its 409, all decided under ONE lock (no out-of-lock
        re-lookup that could race the active run finishing and surface a never-registered id). Only
        the in-memory dict op runs under the lock (NO DB/I/O), so the event loop's get()/active_for()
        never contend with a blocking call. The caller creates the record around this reserve and
        rolls back on a record-create failure, so two concurrent starts can't both pass the guard."""
        with self._lock:
            existing = self.active_for(run.engagement_id)
            if existing is not None:
                return existing
            self._runs[run.run_id] = run
            return None


class ReconRunActive(RuntimeError):
    """Raised by start_recon_run when a run is already active for the engagement (one per engagement
    — the funnel is shared). Carries the active run's id so the start route's 409 can name the run to
    halt, giving the operator a recovery path instead of a wedged engagement."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        super().__init__(f"a recon run ({run_id}) is already active for this engagement")


# Process-wide singleton.
manager = ReconManager()

# How long a registered run may show NO activity before a contending start treats it as abandoned
# and reaps it (ADR follow-up). Generous enough that it can never fire on a live run — one bumps
# last_activity on every emit, so it stays seconds-fresh — but short enough that an abandoned run
# (POSTed but never driven, or a socket that dropped and never reconnected) stops wedging new starts.
RECON_RUN_TTL_SECS: float = 1800.0   # 30 minutes


def start_recon_run(
    engagement_id: str,
    *,
    target: str,
    autonomy,
    select_top_n: int = DEFAULT_SELECT_TOP_N,
    passive_only: bool = False,
    run_id: str | None = None,
    ttl_secs: float = RECON_RUN_TTL_SECS,
    now: float | None = None,
    finish: Callable[..., None] | None = None,
) -> ReconRun:
    """Persist a recon run record (kind='recon') and register a process-local `ReconRun`, returned
    to the caller. The autonomy dial degrades to the safe default on a garbage/absent value
    (never raises), and `select_top_n` is clamped to [1, MAX_SELECT_TOP_N] so an out-of-range cap
    can't defeat the bound on unattended active scanning (ADR R4).

    No time cap is accepted here: the driver has no time bound yet, so persisting one would record
    a limit nothing enforces. A time cap belongs with driver-level enforcement when that lands.

    Only ONE run may be active per engagement (the funnel is shared): the run is reserved in-memory
    atomically via manager.register_exclusive, then its record is created OFF the registry lock and
    rolled back if that insert fails (so a failed insert doesn't wedge the engagement). A second
    start raises ReconRunActive naming the active run, so the route's 409 lets the operator resume or
    halt it over /ws/recon rather than being wedged."""
    level = normalize(autonomy)
    cap = clamp_select_top_n(select_top_n)
    rid = run_id or uuid.uuid4().hex
    run = ReconRun(run_id=rid, engagement_id=engagement_id, level=level,
                   select_top_n=cap, target=target, passive_only=passive_only)
    if now is not None:
        run.last_activity = now   # keep the fresh run's clock on the injected timeline (tests)

    active = manager.register_exclusive(run)
    if active is not None:
        # Contention: a run is already registered for this engagement (the funnel is shared). If that
        # run has shown NO activity within the TTL it is almost certainly abandoned — POSTed but never
        # driven, or a dropped socket that never reconnected (a disconnect is deliberately
        # non-finalizing so a run stays resumable, which is exactly what lets one linger at a permanent
        # 409). Reap it and claim the slot: the funnel is persisted per stage, so the new run RESUMES
        # the prior progress rather than losing it. A genuinely live run bumps last_activity on every
        # emit, so it stays well inside the TTL and is never reaped — the 409 still stands for it.
        clk = now if now is not None else time.monotonic()
        if clk - active.last_activity > ttl_secs:
            _reap_stale(active, finish=finish)
            active = manager.register_exclusive(run)
            if active is not None:
                raise ReconRunActive(active.run_id)   # another start claimed the freed slot in the race
        else:
            raise ReconRunActive(active.run_id)   # a real, LIVE run (decided under one lock)

    try:
        create_recon_run(engagement_id, target=target, autonomy=level, run_id=rid)
    except Exception:
        manager.remove(rid)   # roll back the reservation so a failed insert doesn't wedge the engagement
        raise
    return run


def _reap_stale(run: ReconRun, *, finish: Callable[..., None] | None = None) -> None:
    """Prune an abandoned run from the registry and best-effort finish its record 'expired'. Sync
    (the start path is sync): the record-finish is a direct call and a DB error is logged, never
    raised, so a transient failure can't block a new run from starting. The funnel is left untouched,
    so the run that replaces this one resumes the persisted progress. No terminal event is emitted —
    the run is abandoned, so there is no socket listening."""
    finish = _resolve_finish(finish)
    run.status = "expired"
    manager.remove(run.run_id)
    try:
        finish(run.run_id, status="expired")
    except Exception:
        log.exception("recon run %s: finishing expired record failed", run.run_id)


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
        )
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
        await seed_phase(run.engagement_id, run.target, funnel, emit=emit_safe)
        run.seeded = True
        try:
            await attr_phase(run.engagement_id, run.target, emit=emit_safe)
        except Exception:
            log.exception("recon run %s: attribution enrichment failed (continuing)", run.run_id)


async def drive(
    run: ReconRun,
    *,
    emit: Emit,
    load_funnel: Callable[[str], Awaitable[Funnel]] = _default_load_funnel,
    build_runners: Callable = build_recon_runners,
    drive_fn: Callable = drive_recon,
    seed_phase: Callable = run_passive_seed,
    attr_phase: Callable = run_attribution_phase,
    finish: Callable[..., None] | None = None,
    registry: ReconManager = manager,
) -> str:
    """Drive `run`'s funnel from its current `reached` stage to the next seam, streaming the
    driver's wire events through `emit`. Loads the funnel; on a FRESH run (empty funnel) runs the
    passive-OSINT seed FRONT phase first (ADR R2 — no target contact, auto at every dial level, no
    scope gate), which seeds the cohort and persists it; a resumed run (funnel already populated)
    skips it. Then builds the live runners bound to `emit` and hands them to the pure driver.

    On a clean outcome the run's `reached`/`status` are refreshed; a 'paused' run stays live, any
    other (terminal) status finishes the record, emits a run-terminal event, and prunes the run. On
    a failure — the funnel load or runner wiring, a stage-runner crash, or any other driver exception
    — the run is marked 'failed' (state + best-effort record finish), always pruned, and the error is
    swallowed so the caller's task never dies and the registry slot is always freed. Streaming and
    terminal events both go through a guarded emit, so a dropped display socket mid-run never fails an
    otherwise-good run. Under the approve-* dial levels the driver pauses before each stage having run
    nothing, so `drive` alone cannot step those forward — that is the operator-approved `advance`;
    `drive` fully carries the auto-within-scope path and resumes an interrupted auto run. Returns the
    outcome: 'done' | 'paused' | 'failed'.

    The funnel loader, runner factory, driver, record-finisher and registry are injected (production
    defaults supplied) so the lifecycle is unit-testable without a DB, network, real funnel, or the
    process-wide registry."""
    finish = _resolve_finish(finish)
    emit_safe = _guarded_emit(emit, run)

    try:
        funnel = await load_funnel(run.engagement_id)
        run_stage, run_select = build_runners(emit_safe)
    except Exception:
        log.exception("recon run %s failed during setup", run.run_id)
        return await _fail(run, emit_safe, finish=finish, registry=registry)

    # Reconcile the resume point with the persisted funnel: a run interrupted mid-flight (a WS
    # disconnect cancels the task, bypassing the in-memory reached update in _drive_loaded) must
    # resume from the funnel's real progress, not re-walk from SEED. _reached_stage is None for a
    # fresh funnel, so `or run.reached` keeps any in-memory value when there's nothing to reconcile.
    run.reached = _reached_stage(funnel) or run.reached

    try:
        await _seed_if_fresh(run, funnel, emit_safe=emit_safe,
                             seed_phase=seed_phase, attr_phase=attr_phase)
    except Exception:
        log.exception("recon run %s failed during passive seed", run.run_id)
        return await _fail(run, emit_safe, finish=finish, registry=registry)

    if run.passive_only:
        # "Autonomous passive" mode (ADR R2): the passive FRONT phase (seed + attribution) IS the
        # whole run — it sends no target traffic, so the active funnel is never entered and the
        # dial/cap are irrelevant (nothing to gate). The FRONT phase has completed above, so finish
        # the run exactly as a clean funnel completion would: refresh the resume point, emit the
        # run-terminal event, finish the record 'done', and prune. (A seed failure already returned
        # 'failed' above, so reaching here means the passive sweep succeeded.)
        run.reached = _reached_stage(funnel) or run.reached
        run.status = "done"
        await emit_safe({"type": "recon_done", "status": "done"})
        await _finalize(run, "done", finish=finish, registry=registry)
        return "done"

    return await _drive_loaded(run, funnel, run_stage, run_select, emit_safe=emit_safe,
                               drive_fn=drive_fn, finish=finish, registry=registry)


async def advance(
    run: ReconRun,
    *,
    emit: Emit,
    load_funnel: Callable[[str], Awaitable[Funnel]] = _default_load_funnel,
    build_runners: Callable = build_recon_runners,
    select_stream: Callable = stream_select,
    persist: Callable[[Funnel], Awaitable[None]] = _default_persist,
    drive_fn: Callable = drive_recon,
    seed_phase: Callable = run_passive_seed,
    attr_phase: Callable = run_attribution_phase,
    finish: Callable[..., None] | None = None,
    registry: ReconManager = manager,
) -> str:
    """Run the ONE stage the operator just approved at a pause, then continue to the next seam.

    The approve-* dial levels pause BEFORE each stage, so this — not `drive` — is how an operator
    steps such a run forward: it executes the pending stage (the one after the run's reached stage)
    through the shared stage envelope (recon_stage start/persist/error/done), advancing the funnel
    one step, then continues on the SAME loaded funnel to emit the next pause / finish a now-terminal
    run (no reload — see `_drive_loaded`).

    The pending stage is a probe/enrich stage (run via the live funnel runner under a per-run
    governor) or SELECT — here the operator-approved bare gate on the operator's existing hand-picks
    (no scored auto-promotion; that is the auto-within-scope path `drive` takes). If nothing remains
    to advance (the funnel is already past SELECT), the run is resolved as done (terminal event +
    finish + prune) rather than silently no-op'ing, so a late/duplicate approve never hangs the
    operator or leaks a registered run. A failure advancing the stage marks the run failed + emits
    the terminal event + finishes/prunes, exactly like `drive`. Dependencies are injected (production
    defaults) for offline unit testing."""
    finish = _resolve_finish(finish)
    emit_safe = _guarded_emit(emit, run)

    try:
        funnel = await load_funnel(run.engagement_id)
        run_stage, run_select = build_runners(emit_safe)
        # A fresh run advanced without a prior drive() still gets its seed+attribution FRONT phase, so
        # discovery never silently skips on a non-start-then-advance caller order.
        await _seed_if_fresh(run, funnel, emit_safe=emit_safe,
                             seed_phase=seed_phase, attr_phase=attr_phase)
    except Exception:
        log.exception("recon run %s failed during advance setup/seed", run.run_id)
        return await _fail(run, emit_safe, finish=finish, registry=registry)

    if run.passive_only:
        # Mirror drive()'s R2 short-circuit: a passive-only run NEVER enters the active funnel. advance
        # is not normally reached for one (drive() completes it in a single call), but guard here too so
        # the zero-target-traffic invariant can't be broken if the flow ever makes a passive run
        # pausable/advanceable — otherwise this would fall through and run the next active stage.
        run.reached = _reached_stage(funnel) or run.reached
        run.status = "done"
        await emit_safe({"type": "recon_done", "status": "done"})
        await _finalize(run, "done", finish=finish, registry=registry)
        return "done"

    # Reconcile the resume point with the persisted funnel BEFORE choosing the stage to advance, so a
    # reconnected run whose in-memory reached went stale steps the right stage (not a re-run).
    run.reached = _reached_stage(funnel) or run.reached
    pending = next_stage(run.reached or Stage.SEED)
    if pending is None:
        # Already past the terminal SELECT stage — the funnel is complete. Resolve the run instead
        # of no-op'ing, so a late/duplicate advance sends a terminal event and frees the record+slot.
        run.status = "done"
        await emit_safe({"type": "recon_done", "status": "done"})
        await _finalize(run, "done", finish=finish, registry=registry)
        return "done"

    async def _body() -> None:
        if pending is Stage.SELECT:
            # SELECT honors the run's dial (not a fixed bare gate): auto-within-scope auto-promotes
            # the scored top-N, the approve levels run the bare gate on the operator's hand-picks
            # (the funnel UI set node.selected). This keeps advance's SELECT consistent with the
            # driver's SELECT_AUTO / SELECT_OPERATOR split when an auto run is stepped here.
            top_n = run.select_top_n if select_auto(run.level) else None
            await select_stream(funnel, emit_safe, top_n=top_n)
        else:
            await run_stage(pending, funnel)

    try:
        await run_stage_live(_body, pending.value, emit=emit_safe, persist=persist, funnel=funnel)
    except Exception:
        log.exception("recon run %s failed advancing %s", run.run_id, pending.value)
        run.reached = _reached_stage(funnel) or run.reached
        return await _fail(run, emit_safe, finish=finish, registry=registry)

    # The stage completed, so every ready node advanced (or was eliminated) — the cohort is now at
    # `pending`. Move the resume point forward monotonically to `pending`; deriving it from alive
    # nodes would regress to None (stalling the run) when the stage eliminated every host. Then
    # continue on the SAME funnel + runners (no reload) to the next pause / terminal.
    run.reached = pending
    return await _drive_loaded(run, funnel, run_stage, run_select, emit_safe=emit_safe,
                               drive_fn=drive_fn, persist=persist, finish=finish, registry=registry)


async def halt(
    run: ReconRun,
    *,
    emit: Emit,
    finish: Callable[..., None] | None = None,
    registry: ReconManager = manager,
) -> str:
    """Stop a run the operator halted. Called by the WS handler AFTER it has cancelled the in-flight
    drive/advance task: cancellation raises CancelledError (a BaseException the drive loops don't
    catch), so the run would otherwise be left dangling in 'running' — its record never finished,
    its registry slot never freed, and `active_for` would wedge the engagement at a permanent 409.
    This marks it 'halted', emits the run-terminal event, finishes the record, and prunes it, so the
    operator gets confirmation and can start a fresh run. Per-stage progress already persisted by the
    driver is kept; only the interrupted stage's partial work is lost.

    If the run already finished while the WS handler was awaiting the task cancellation — the drive
    task ran to 'done'/'failed' and pruned itself — this no-ops: the run is no longer registered, so
    we must NOT re-finish the record (that would flip a just-written 'done' to 'halted') or emit a
    second terminal event. Returns the run's final status in that case."""
    if registry.get(run.run_id) is None:
        return run.status   # already terminal (completed/failed during cancellation) — nothing to halt
    finish = _resolve_finish(finish)
    emit_safe = _guarded_emit(emit, run)
    run.status = "halted"
    await emit_safe({"type": "recon_done", "status": "halted"})
    await _finalize(run, "halted", finish=finish, registry=registry)
    return "halted"
