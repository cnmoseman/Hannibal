"""The driving loop for an L3 autopilot run (Slice 6).

Turns the crank on a started `AutopilotRun`: steps it until it pauses (Tier-2 confirm) or
terminates, distilling a receipts-grounded finding from each executed step, persisting
findings + the run record, and emitting wire events through an injected async `emit`
callback (the WebSocket handler forwards them to the operator).

The controller stays pure; this is where step results become findings and DB state.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable, Optional

from src.autopilot.findings import distill_finding, finish_run_record, record_finding
from src.autopilot.loop import AutopilotRun, RunStatus

log = logging.getLogger(__name__)

Emit = Callable[[dict], Awaitable[None]]
# distill(command, output) -> finding dict or None. Sync or async.
Distill = Callable[[str, str], object]

_TERMINAL = (RunStatus.DONE, RunStatus.HALTED, RunStatus.ERROR, RunStatus.BLOCKED)


async def _default_distill(command: str, output: str) -> Optional[dict]:
    # Real LLM distillation is blocking — keep it off the event loop.
    return await asyncio.to_thread(distill_finding, command, output)


async def _maybe_await(value):
    if asyncio.iscoroutine(value):
        return await value
    return value


def _wire(ev) -> dict:
    """Translate a controller StepEvent into a wire event for the operator UI."""
    return {
        "type": "auto_paused" if ev.kind == "paused" else "auto_step",
        "kind": ev.kind,
        "stage": ev.stage,
        "command": ev.command,
        "tier": ev.tier,
        "status": ev.status.value if hasattr(ev.status, "value") else ev.status,
        "reason": ev.reason,
        "pause_kind": ev.pause_kind,        # 'tier2' | 'scope'
        "blocked_hosts": ev.blocked_hosts,  # for a scope pause: host(s) to authorize
        "selected_by": ev.selected_by,      # 'chain' | 'llm' — how the command was chosen (W4)
    }


async def _process_executed(run_id: str, run: AutopilotRun, ev, distill: Distill,
                            emit: Emit) -> None:
    """Distill a finding from an executed step's output and persist + emit it."""
    output = getattr(ev.result, "output", "") or ""
    finding = await _maybe_await(distill(ev.command, output))
    if finding:
        record_finding(run.config.engagement_id, run_id, finding)
        await emit({"type": "auto_finding", "stage": ev.stage, "finding": finding})


def _tally(run: AutopilotRun, ev) -> None:
    """Count an executed step by how it was selected (chain vs llm) — the W4 savings metric.

    Stored on the run so it survives across drive()/confirm_and_continue() turns; each `chain`
    step is one selection LLM call avoided."""
    counts = getattr(run, "selected_by_counts", None)
    if counts is None:
        counts = {"chain": 0, "llm": 0}
        run.selected_by_counts = counts
    if ev.selected_by in counts:
        counts[ev.selected_by] += 1


async def _consume(run_id: str, run: AutopilotRun, ev, distill: Distill, emit: Emit) -> None:
    """Emit + (if executed) distill a single event."""
    await emit(_wire(ev))
    if ev.kind == "executed":
        _tally(run, ev)
        await _process_executed(run_id, run, ev, distill, emit)


async def drive(run_id: str, run: AutopilotRun, *, emit: Emit,
                distill: Distill = _default_distill) -> str:
    """Step the run until it pauses or terminates. Returns the final status string.

    Each turn advances the run by a BATCH (one or more concurrently-run independent commands);
    the batch's events are consumed in SUBMISSION order so findings are recorded and emitted in a
    deterministic order and each finding still traces to its exact producing command. The inner
    loop stops the moment the run pauses (Tier-2 / scope confirm) or goes terminal, so a Tier-2
    command batched behind a Tier-1 prefix never slips past its confirm gate."""
    while True:
        events = await run.step_batch()
        for ev in events:
            if ev.kind == "noop":
                return run.status.value
            await _consume(run_id, run, ev, distill, emit)
            if run.status == RunStatus.PAUSED_CONFIRM:
                return "paused"
            if run.status in _TERMINAL:
                finish_run_record(run_id, status=run.status.value)
                counts = getattr(run, "selected_by_counts", {"chain": 0, "llm": 0})
                await emit({"type": "auto_done", "status": run.status.value,
                            "reason": run.stop_reason, "selected_by_counts": counts})
                return run.status.value


async def confirm_and_continue(run_id: str, run: AutopilotRun, *, emit: Emit,
                               distill: Distill = _default_distill) -> str:
    """Run the paused Tier-2 step (operator confirmed), then resume driving."""
    ev = await run.confirm()
    if ev.kind == "executed":
        await _consume(run_id, run, ev, distill, emit)
    return await drive(run_id, run, emit=emit, distill=distill)


async def halt(run_id: str, run: AutopilotRun, *, emit: Emit) -> str:
    """Operator stop — terminal."""
    ev = run.halt()
    finish_run_record(run_id, status=run.status.value)
    await emit({"type": "auto_done", "status": run.status.value, "reason": ev.reason})
    return run.status.value
