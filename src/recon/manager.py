"""Recon run manager (P2.3) — process-local lifecycle for an active recon run.

Run caps (ADR R6): drive()/advance() run under `_with_caps`, which enforces the run's time, host,
footprint and consecutive-failure caps (src.recon.caps) and ends a run that hits one as 'capped'.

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

import logging
import time
import uuid
from collections.abc import Awaitable, Callable

from src.osint.active_funnel.model import Funnel, Stage, next_stage
from src.recon.attribution import run_attribution_phase
from src.recon.autonomy import (
    DEFAULT_SELECT_TOP_N,
    Autonomy,  # noqa: F401 - re-exported (callers use manager.Autonomy)
    clamp_select_top_n,
    normalize,
    pauses_before_active_probe,
    select_auto,
)
from src.recon.caps import CapExceeded, CapTracker, MeteredEmit, RunCaps
from src.recon.driver import _default_persist, drive_recon, pending_probes, run_stage_live
from src.recon.lifecycle import (  # noqa: F401 - the private helpers are re-exported for callers/tests
    _capped,
    _default_load_funnel,
    _drive_loaded,
    _fail,
    _finalize,
    _guarded_emit,
    _reached_stage,
    _resolve_finish,
    _seed_if_fresh,
    _with_caps,
)
from src.recon.registry import ReconManager, ReconRun, ReconRunActive  # noqa: F401 - re-exported
from src.recon.runners import build_recon_runners, stream_select
from src.recon.runs import create_recon_run
from src.recon.seed import run_passive_seed

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]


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
    caps: RunCaps | None = None,
    run_id: str | None = None,
    ttl_secs: float = RECON_RUN_TTL_SECS,
    now: float | None = None,
    finish: Callable[..., None] | None = None,
) -> ReconRun:
    """Persist a recon run record (kind='recon') and register a process-local `ReconRun`, returned
    to the caller. The autonomy dial degrades to the safe default on a garbage/absent value
    (never raises), and `select_top_n` is clamped to [1, MAX_SELECT_TOP_N] so an out-of-range cap
    can't defeat the bound on unattended active scanning (ADR R4).

    `caps` are the run's stop/budget caps (ADR R6); omitted, they come from the `recon` config
    section (always clamped — see src.recon.caps). The time cap is recorded on the run record, and
    its clock starts now: drive()/advance() enforce it, together with the host, footprint and
    consecutive-failure caps, and end the run 'capped' when one is hit.

    Only ONE run may be active per engagement (the funnel is shared): the run is reserved in-memory
    atomically via manager.register_exclusive, then its record is created OFF the registry lock and
    rolled back if that insert fails (so a failed insert doesn't wedge the engagement). A second
    start raises ReconRunActive naming the active run, so the route's 409 lets the operator resume or
    halt it over /ws/recon rather than being wedged."""
    level = normalize(autonomy)
    cap = clamp_select_top_n(select_top_n)
    rid = run_id or uuid.uuid4().hex
    run_caps = caps if caps is not None else _configured_caps()
    run = ReconRun(run_id=rid, engagement_id=engagement_id, level=level,
                   select_top_n=cap, target=target, passive_only=passive_only,
                   tracker=CapTracker(run_caps))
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
        create_recon_run(engagement_id, target=target, autonomy=level,
                         time_cap_secs=float(run_caps.time_cap_secs), run_id=rid)
    except Exception:
        manager.remove(rid)   # roll back the reservation so a failed insert doesn't wedge the engagement
        raise
    return run


def _configured_caps() -> RunCaps:
    """The run caps from the `recon` config section. A config-load failure degrades to the built-in
    defaults (still finite caps) rather than failing the start."""
    try:
        from src.config import get_config
        return RunCaps.from_config(get_config().recon)
    except Exception:
        log.exception("recon caps: config unavailable, using built-in defaults")
        return RunCaps()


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
    process-wide registry.

    Run caps (ADR R6): the whole call runs under `_with_caps`, so a run that is out of time, over the
    host cap, out of footprint budget or past the consecutive-failure threshold ends 'capped' — its
    in-flight work cancelled, the record finished 'capped:<cap>', a terminal
    `recon_done{status:'capped', cap, detail}` emitted, and the run pruned."""
    finish = _resolve_finish(finish)
    emit_safe = _guarded_emit(emit, run)

    async def _body() -> str:
        return await _drive_body(run, emit_safe=emit_safe, load_funnel=load_funnel,
                                 build_runners=build_runners, drive_fn=drive_fn, seed_phase=seed_phase,
                                 attr_phase=attr_phase, finish=finish, registry=registry)

    return await _with_caps(run, _body, emit_safe=emit_safe, finish=finish, registry=registry)


async def _drive_body(run: ReconRun, *, emit_safe: Emit, load_funnel: Callable, build_runners: Callable,
                      drive_fn: Callable, seed_phase: Callable, attr_phase: Callable,
                      finish: Callable[..., None], registry: ReconManager) -> str:
    """drive()'s work, run under the caps deadline by `_with_caps`."""
    try:
        funnel = await load_funnel(run.engagement_id)
        run_stage, run_select = build_runners(MeteredEmit(emit_safe, run.tracker))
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
    except CapExceeded:
        raise   # passive API budget spent — _with_caps ends the run 'capped', not 'failed'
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
    node: str | None = None,
) -> str:
    """Run the ONE stage the operator just approved at a pause, then continue to the next seam.

    Under approve-each the approved unit is ONE HOST's probe at the pending stage, not the whole
    stage: `node` must name the host the operator approved (the WS handler passes the `node` the
    client echoes back from the `recon_paused{pause_kind:'probe'}` frame). Only that host is probed
    (the stage runner scoped with `only=[node]`), then the run pauses again before the next host. An
    approval that names no host, or one that is not waiting at the pending stage, runs NOTHING and
    simply re-issues the pause — an unapproved host is never probed. The same run caps as drive()
    apply (see `_with_caps`), checked before the approved stage/probe runs.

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

    async def _body() -> str:
        return await _advance_body(run, node, emit_safe=emit_safe, load_funnel=load_funnel,
                                   build_runners=build_runners, select_stream=select_stream,
                                   persist=persist, drive_fn=drive_fn, seed_phase=seed_phase,
                                   attr_phase=attr_phase, finish=finish, registry=registry)

    return await _with_caps(run, _body, emit_safe=emit_safe, finish=finish, registry=registry)


async def _advance_body(run: ReconRun, node: str | None, *, emit_safe: Emit, load_funnel: Callable,
                        build_runners: Callable, select_stream: Callable, persist: Callable,
                        drive_fn: Callable, seed_phase: Callable, attr_phase: Callable,
                        finish: Callable[..., None], registry: ReconManager) -> str:
    """advance()'s work, run under the caps deadline by `_with_caps`."""
    try:
        funnel = await load_funnel(run.engagement_id)
        run_stage, run_select = build_runners(MeteredEmit(emit_safe, run.tracker))
        # A fresh run advanced without a prior drive() still gets its seed+attribution FRONT phase, so
        # discovery never silently skips on a non-start-then-advance caller order.
        await _seed_if_fresh(run, funnel, emit_safe=emit_safe,
                             seed_phase=seed_phase, attr_phase=attr_phase)
    except CapExceeded:
        raise   # passive API budget spent — _with_caps ends the run 'capped', not 'failed'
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

    # Run caps: never run an approved stage/probe on a run that is out of time, over the host cap or
    # out of footprint budget (raises CapExceeded → _with_caps ends the run 'capped').
    run.tracker.check_stage(pending, funnel)

    # approve-each: the approved unit is one host's probe. Resolve WHICH host the operator approved.
    probe_node: str | None = None
    if pauses_before_active_probe(run.level):
        # Walk past any active stage with no host left to approve — exactly the walk the driver does
        # before it pauses — so `pending` is the stage the operator's pause actually named (a host
        # whose spent probe left it behind must not pin the run to an earlier stage).
        while pending is not Stage.SELECT and not pending_probes(funnel, pending, run.probed):
            run.reached = pending
            pending = next_stage(pending) or Stage.SELECT
        if pending is not Stage.SELECT:
            if node not in pending_probes(funnel, pending, run.probed):
                # The approval doesn't name a host waiting here (absent/stale): run NOTHING and let
                # the driver re-issue the right pause.
                return await _drive_loaded(run, funnel, run_stage, run_select, emit_safe=emit_safe,
                                           drive_fn=drive_fn, persist=persist, finish=finish,
                                           registry=registry)
            probe_node = node

    async def _body() -> None:
        if probe_node is not None:
            # Marked before it runs: an approved probe is spent whether or not it moves the host.
            run.probed.add((pending.value, probe_node))
            await run_stage(pending, funnel, only=[probe_node])
        elif pending is Stage.SELECT:
            # SELECT honors the run's dial (not a fixed bare gate): auto-within-scope auto-promotes
            # the scored top-N, the approve levels run the bare gate on the operator's hand-picks
            # (the funnel UI set node.selected). This keeps advance's SELECT consistent with the
            # driver's SELECT_AUTO / SELECT_OPERATOR split when an auto run is stepped here.
            top_n = run.select_top_n if select_auto(run.level) else None
            await select_stream(funnel, emit_safe, top_n=top_n)
        else:
            await run_stage(pending, funnel)

    try:
        await run_stage_live(_body, pending.value, emit=emit_safe, persist=persist, funnel=funnel,
                             node=probe_node)
    except CapExceeded:
        run.reached = _reached_stage(funnel) or run.reached   # capped mid-stage (funnel persisted)
        raise
    except Exception:
        log.exception("recon run %s failed advancing %s", run.run_id, pending.value)
        run.reached = _reached_stage(funnel) or run.reached
        return await _fail(run, emit_safe, finish=finish, registry=registry)

    # The stage completed, so every ready node advanced (or was eliminated) — the cohort is now at
    # `pending`. Move the resume point forward monotonically to `pending`; deriving it from alive
    # nodes would regress to None (stalling the run) when the stage eliminated every host. Then
    # continue on the SAME funnel + runners (no reload) to the next pause / terminal.
    # After an approve-each probe the stage is only complete once no host is left waiting on it.
    if probe_node is None or not pending_probes(funnel, pending, run.probed):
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
