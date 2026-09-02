"""L3 autopilot loop controller — the staged-playbook state machine (Slice 2).

Pure and dependency-injected for testability: the controller owns stage order, stop
conditions, the Tier-2 pause, and scope/tier enforcement, but the LLM step-selector, the
command executor, and the clock are injected. `classify()` and `scope_gate.check_scope`
are used directly (they are deterministic).

A driver calls `step()` repeatedly until the run reaches a terminal status, or until it
parks at PAUSED_CONFIRM — at which point the operator calls `confirm()` or `halt()`. The
controller never runs its own loop, so pause/resume and tests are straightforward.

Design decisions: ADR 0001 (tiers), 0003 (staged playbook), 0004 (stop conditions),
0006 (driven by engagement record). See docs/prd/l3-autonomous-engine.md.
"""
from __future__ import annotations

import asyncio
import inspect
import ipaddress
import time as _time
from dataclasses import dataclass
from enum import Enum
from typing import Awaitable, Callable, List, Optional, Protocol, Sequence, Union

from src.autopilot.classify import STAGES, classify, resolve_tool
from src.autopilot.typed_output import extract_all
from src.common.fanout import as_completed_bounded
from src.safeguards import command_lint, scope_gate
from src.tools import registry
from src.tools.schema import ToolDefinition


async def _maybe_await(value):
    """Await `value` if it is a coroutine/awaitable, else return it as-is.

    Lets the controller accept either sync stubs (tests) or the real async provider /
    LLM selector without branching at every call site.
    """
    if inspect.isawaitable(value):
        return await value
    return value

# How many consecutive executor failures end the run as ERROR (ADR 0004 hard error).
_DEFAULT_FAILURE_THRESHOLD = 3

# Output markers (+ exit 127) that mean a command never really ran — a missing wordlist,
# missing binary, bad path. These are ENVIRONMENT errors, not a scan that ran and failed, so
# they don't count toward the fatal repeated-failure threshold (the selector self-corrects).
_ENV_ERROR_MARKERS = (
    "no such file or directory", "does not exist", "command not found",
    "cannot access", "not recognized as",
)


def _is_env_error(exit_code: int, output: str) -> bool:
    if exit_code == 127:  # shell: command not found
        return True
    low = (output or "").lower()
    return any(m in low for m in _ENV_ERROR_MARKERS)


class RunStatus(str, Enum):
    RUNNING = "running"
    PAUSED_CONFIRM = "paused_confirm"
    DONE = "done"
    HALTED = "halted"
    ERROR = "error"
    BLOCKED = "blocked"


def _terminal(status: RunStatus) -> bool:
    return status in (RunStatus.DONE, RunStatus.HALTED, RunStatus.ERROR, RunStatus.BLOCKED)


def allowed_stages(engagement_type: Optional[str]) -> list[str]:
    """The stages an engagement_type may run (ADR 0006 tier ceiling).

    vuln_assessment is Tier 1 only — it stops before the exploit stage. Everything else
    (pentest, red_team, unknown, None) gets the full skeleton, defaulting to pentest.
    """
    if engagement_type == "vuln_assessment":
        return list(STAGES[:-1])  # drop "exploit"
    return list(STAGES)


def derive_target(scope_json: dict) -> Optional[str]:
    """Default the run target from the engagement scope: first domain, else first ip."""
    for key in ("domains", "ips"):
        vals = scope_json.get(key) or []
        if vals:
            return vals[0]
    return None


class ExecResult(Protocol):
    exit_code: int


# select_step(stage, allowed_tools, context) -> a concrete command, or None to end the
# stage. May be sync (tests) or async (real LLM selector).
SelectStep = Callable[[str, list[str], dict], Union[Optional[str], Awaitable[Optional[str]]]]
# select_batch(stage, allowed_tools, context) -> a list of candidate commands to consider for
# concurrent fan-out within the stage (each meant to be INDEPENDENT of the others' output). The
# controller still gates every one (lint/tier/scope) and only runs the leading eligible prefix.
# May be sync (tests) or async (real LLM batch selector). None => synthesized from select_step.
SelectBatch = Callable[[str, list[str], dict], Union[List[str], Awaitable[List[str]]]]
# execute(command) -> a result exposing exit_code. May be sync or async.
Execute = Callable[[str], Union[ExecResult, Awaitable[ExecResult]]]
# lint(command) -> list of issues; empty = clean.
Lint = Callable[[str], list[str]]
# chain(stage, allowed_tools, facts) -> a deterministic next command, or None to defer to the LLM
# selector. Injected (src.autopilot.chaining.make_chain_step); may be sync or async. See step().
ChainStep = Callable[[str, list[str], dict], Union[Optional[str], Awaitable[Optional[str]]]]


@dataclass
class RunConfig:
    engagement_id: str
    target: str
    scope_json: dict
    engagement_type: str = "pentest"
    enabled_tools: Optional[list[str]] = None  # None => all registered tools enabled
    step_cap: int = 20
    stage_step_cap: int = 4  # max commands per stage before force-advancing (anti-churn)
    # Max commands run CONCURRENTLY within one stage's batch. Kept modest (<= stage_step_cap so a
    # batch can never exceed the per-stage budget) because the StealthGovernor is NOT wired into
    # the autopilot CLI executor — a burst of loud scanners on one host is a rate/scope hazard, so
    # this is the ceiling on that burst. Default 4 mirrors stage_step_cap.
    stage_concurrency: int = 4
    time_cap_secs: float = 1800.0
    failure_threshold: int = _DEFAULT_FAILURE_THRESHOLD
    # Kill-switch for the deterministic I/O-typed chainer (W4). True (default) lets the injected
    # `chain` selector take a first try each step; False means the chainer is never consulted and
    # every step goes to the LLM selector exactly as before.
    deterministic_chaining: bool = True


@dataclass
class StepEvent:
    kind: str  # executed | paused | stage_skipped | stage_advanced | blocked | stopped | noop
    status: RunStatus
    stage: Optional[str] = None
    command: Optional[str] = None
    tier: Optional[int] = None
    result: object = None
    reason: Optional[str] = None
    pause_kind: Optional[str] = None  # 'tier2' | 'scope' — why a paused event paused
    blocked_hosts: Optional[list[str]] = None  # for a scope pause: the host(s) to authorize
    selected_by: Optional[str] = None  # 'chain' | 'llm' — how the command was chosen (W4 metric)


class AutopilotRun:
    def __init__(
        self,
        config: RunConfig,
        *,
        select_step: SelectStep,
        execute: Execute,
        select_batch: Optional[SelectBatch] = None,
        chain: Optional[ChainStep] = None,
        now: Callable[[], float] = _time.monotonic,
        lint: Lint = command_lint.lint_command,
        tools: Optional[Sequence[ToolDefinition]] = None,
    ) -> None:
        self.config = config
        self._select_step = select_step
        self._execute = execute
        # The deterministic I/O-typed chainer (W4). Optional and DI: when None (or the config
        # kill-switch is off) the loop behaves byte-identically to before — every step goes to the
        # LLM selector. When set, it gets a first try each step (see step()); anything it returns
        # still flows through the identical lint -> tier -> scope gates.
        self._chain: Optional[ChainStep] = chain
        # Run-scoped typed-output fact store {kind: [validated tokens]}, populated after every
        # successful command (serial AND batched) and read by the chainer. Facts persist for the
        # whole run so a fact produced early (e.g. nmap's open_ports) is available to a later stage.
        self._facts: dict[str, list[str]] = {}
        # A batch selector is optional. When omitted, step_batch() routes straight to the serial
        # step() (see there), so it is byte-identical to the serial contract AND never double-runs
        # a stateful selector. External callers that never pass select_batch keep the exact serial
        # behavior (backward-compat). Only an explicit batch selector enables intra-stage fan-out.
        self._select_batch: Optional[SelectBatch] = select_batch
        self._now = now
        self._lint = lint
        self._tools = list(tools) if tools is not None else None

        self._stages = allowed_stages(config.engagement_type)
        self._stage_index = 0
        self._stage_step_count = 0  # commands executed in the current stage
        self.step_count = 0
        self.status = RunStatus.RUNNING
        self.stop_reason: Optional[str] = None
        self._consecutive_failures = 0
        self._pending_command: Optional[str] = None
        self._pause_kind: Optional[str] = None       # 'tier2' | 'scope'
        self._blocked_hosts: list[str] = []          # hosts awaiting operator authorization
        self._start_time = now()

    # ---- introspection -------------------------------------------------------
    @property
    def stage(self) -> Optional[str]:
        if 0 <= self._stage_index < len(self._stages):
            return self._stages[self._stage_index]
        return None

    @property
    def elapsed(self) -> float:
        return self._now() - self._start_time

    def _tool_list(self) -> Sequence[ToolDefinition]:
        return self._tools if self._tools is not None else registry.list_tools()

    def _enabled(self, tool_name: str) -> bool:
        et = self.config.enabled_tools
        return et is None or tool_name in et

    def _stage_tools(self, stage: str) -> list[str]:
        """Enabled tool names belonging to a stage (stage tools ∩ engagement tools)."""
        return [t.name for t in self._tool_list()
                if t.stage == stage and self._enabled(t.name)]

    # ---- driving -------------------------------------------------------------
    def _advance_stage(self) -> None:
        """Move to the next stage and reset its per-stage step budget."""
        self._stage_index += 1
        self._stage_step_count = 0

    def _stop(self, status: RunStatus, reason: str) -> StepEvent:
        self.status = status
        self.stop_reason = reason
        return StepEvent(kind="stopped", status=status, reason=reason)

    def _check_caps(self) -> Optional[StepEvent]:
        if self.step_count >= self.config.step_cap:
            return self._stop(RunStatus.DONE, "step_cap")
        if self.elapsed >= self.config.time_cap_secs:
            return self._stop(RunStatus.DONE, "time_cap")
        return None

    def _authorize_hosts(self, hosts: list[str]) -> None:
        """Operator-approved scope expansion (run-scoped, in-memory): add discovered hosts
        to this run's scope so the paused command — and further work on them — is allowed.
        Does not persist to the engagement record; the authorization lasts for this run."""
        sj = self.config.scope_json
        for h in hosts:
            try:
                ipaddress.ip_address(h)
                sj.setdefault("ips", []).append(h)
            except ValueError:
                sj.setdefault("domains", []).append(h)

    def _record_facts(self, command: str, result: object) -> None:
        """Drain a successfully executed command's typed output into the run fact store.

        SINGLE chokepoint for fact population, called from BOTH the serial `_run_command` AND the
        `_run_parallel` batch fold (W3's parallel path folds results inline and never calls
        _run_command, so populating facts only in _run_command would starve the chainer of any
        fact produced by a batched command). Resolves the command's tool, extracts only its
        declared `produces` via the whitelist-validating typed_output extractor, and merges the
        validated tokens (de-duplicated, order-preserving) into self._facts."""
        tool = resolve_tool(command, tools=self._tool_list())
        if tool is None or not tool.produces:
            return
        output = getattr(result, "output", "") or ""
        if not output:
            return
        for kind, tokens in extract_all(tool.produces, output).items():
            bucket = self._facts.setdefault(kind, [])
            for tok in tokens:
                if tok not in bucket:
                    bucket.append(tok)

    async def _run_command(self, command: str) -> StepEvent:
        """Scope-gate, then execute a (already tier-cleared, lint-clean) command."""
        scope = scope_gate.check_scope(command, self.config.scope_json)
        if not scope.allowed:
            # Out-of-scope target → PAUSE for operator authorization rather than terminate.
            # A genuinely new host (not a facet of an authorized domain) needs an explicit
            # ok; confirm() adds it to the run scope and runs the command, halt() stops.
            self._pending_command = command
            self._pause_kind = "scope"
            self._blocked_hosts = list(scope.blocked_targets)
            self.status = RunStatus.PAUSED_CONFIRM
            return StepEvent(kind="paused", status=self.status, stage=self.stage,
                             command=command, reason=scope.reason, pause_kind="scope",
                             blocked_hosts=list(scope.blocked_targets))
        result = await _maybe_await(self._execute(command))
        self.step_count += 1
        self._stage_step_count += 1
        exit_code = getattr(result, "exit_code", 0)
        if exit_code != 0 and _is_env_error(exit_code, getattr(result, "output", "") or ""):
            # Environment error (missing wordlist/binary/path) — neutral w.r.t. the fatal
            # repeated-failure counter so a bad path can't kill the run. Surfaced as an
            # executed step; the selector sees it and self-corrects, bounded by the stage cap.
            cls = classify(command, tools=self._tool_list())
            return StepEvent(kind="executed", status=self.status, stage=self.stage,
                             command=command, tier=cls.tier, result=result,
                             reason="environment_error")
        if exit_code != 0:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.config.failure_threshold:
                ev = self._stop(RunStatus.ERROR, "repeated_failures")
                ev.command = command
                ev.result = result
                return ev
        else:
            self._consecutive_failures = 0
            self._record_facts(command, result)  # feed typed output into the chainer (success only)
        cls = classify(command, tools=self._tool_list())
        return StepEvent(kind="executed", status=self.status, stage=self.stage,
                         command=command, tier=cls.tier, result=result)

    async def step(self) -> StepEvent:
        if _terminal(self.status):
            return StepEvent(kind="noop", status=self.status, reason=self.stop_reason)
        if self.status == RunStatus.PAUSED_CONFIRM:
            return StepEvent(kind="paused", status=self.status,
                             command=self._pending_command, tier=2)

        capped = self._check_caps()
        if capped is not None:
            return capped

        if self._stage_index >= len(self._stages):
            return self._stop(RunStatus.DONE, "stages_done")

        stage = self._stages[self._stage_index]

        # Per-stage step budget: once a stage has run its allotment, force-advance even if
        # the selector would keep proposing "one more" command. Stops a stage (e.g. recon
        # churning nmap variants) from monopolizing the run's step budget (ADR 0004).
        if self._stage_step_count >= self.config.stage_step_cap:
            self._advance_stage()
            return StepEvent(kind="stage_advanced", status=self.status, stage=stage,
                             reason="stage_cap")

        stage_tools = self._stage_tools(stage)
        if not stage_tools:
            self._advance_stage()
            return StepEvent(kind="stage_skipped", status=self.status, stage=stage,
                             reason="no_enabled_tools")

        # Deterministic chaining gets the FIRST try (W4): if the run's typed facts unambiguously
        # imply the next command for this stage, use it and skip the LLM call. The kill-switch
        # (config.deterministic_chaining) and a None chainer both fall straight through to the LLM
        # selector, so the default/legacy path is unchanged. Whatever is chosen still flows through
        # the identical lint -> classify(tier) -> scope gates below — chaining never bypasses them.
        command: Optional[str] = None
        selected_by = "llm"
        if self._chain is not None and self.config.deterministic_chaining:
            chained = await _maybe_await(self._chain(stage, stage_tools, self._facts))
            if chained:
                command = chained
                selected_by = "chain"
        if command is None:
            command = await _maybe_await(self._select_step(stage, stage_tools, {"stage": stage}))
            selected_by = "llm"
        if not command:
            self._advance_stage()
            return StepEvent(kind="stage_advanced", status=self.status, stage=stage)

        return await self._gate_and_run(command, selected_by, stage)

    async def _gate_and_run(self, command: str, selected_by: str, stage: str) -> StepEvent:
        """Apply the per-command gates (lint -> classify(tier) -> scope, via _run_command) to an
        already-SELECTED command and run it if clean. The single chokepoint both step() and
        step_batch() route a chosen command through, so a chain-chosen, LLM-chosen, or single-
        eligible-batch command all get identical gating — a Tier-2 always confirm-pauses, an
        out-of-scope one scope-pauses (in _run_command), and nothing rides in unchecked."""
        # Per-step command lint — a flagged command is never executed; move past it so a
        # single malformed proposal can't run and can't wedge the stage in a retry loop.
        issues = self._lint(command)
        if issues:
            self._advance_stage()
            return StepEvent(kind="rejected", status=self.status, stage=stage,
                             command=command, reason="lint: " + "; ".join(issues),
                             selected_by=selected_by)

        cls = classify(command, tools=self._tool_list())
        if cls.tier == 2:
            # Pause for operator confirm before any active/exploitation step (ADR 0001). A chained
            # Tier-2 command parks here exactly like an LLM-chosen one — chaining cannot skip it.
            self._pending_command = command
            self._pause_kind = "tier2"
            self.status = RunStatus.PAUSED_CONFIRM
            return StepEvent(kind="paused", status=self.status, stage=stage,
                             command=command, tier=2, pause_kind="tier2",
                             selected_by=selected_by)

        ev = await self._run_command(command)
        ev.selected_by = selected_by  # a scope pause inside _run_command carries it too
        return ev

    async def step_batch(self) -> list[StepEvent]:
        """Advance the run by a BATCH of independent same-stage commands run concurrently.

        Runs the exact same preflight as step() (terminal/pause short-circuit, cap check, stage
        guards), then asks the batch selector for candidates and builds the leading CONCURRENT-
        ELIGIBLE prefix — walking candidates in order and stopping at the first that is lint-
        flagged, Tier-2, or scope-blocked, capped to the remaining stage/step/concurrency budget.
        A prefix of <= 1 command routes back through the untouched serial step(), so Tier-2
        confirm-pause, scope-pause, lint-reject, env-error and failure-threshold semantics are
        preserved EXACTLY (only a genuine burst of >= 2 clean Tier-1 commands fans out). The
        gate (lint + tier + scope) runs on EVERY command before any executes — nothing rides in
        unchecked — and results are folded in submission order so ordering/attribution hold."""
        # No batch selector wired => serial contract, exactly. Route to step() and never touch a
        # (possibly stateful) selector twice.
        if self._select_batch is None:
            return [await self.step()]

        if _terminal(self.status):
            return [StepEvent(kind="noop", status=self.status, reason=self.stop_reason)]
        if self.status == RunStatus.PAUSED_CONFIRM:
            return [StepEvent(kind="paused", status=self.status,
                              command=self._pending_command, tier=2)]

        capped = self._check_caps()
        if capped is not None:
            return [capped]

        if self._stage_index >= len(self._stages):
            return [self._stop(RunStatus.DONE, "stages_done")]

        stage = self._stages[self._stage_index]

        if self._stage_step_count >= self.config.stage_step_cap:
            self._advance_stage()
            return [StepEvent(kind="stage_advanced", status=self.status, stage=stage,
                              reason="stage_cap")]

        stage_tools = self._stage_tools(stage)
        if not stage_tools:
            self._advance_stage()
            return [StepEvent(kind="stage_skipped", status=self.status, stage=stage,
                              reason="no_enabled_tools")]

        # W4 chain-first on the batch path too: if the run's typed facts unambiguously imply the
        # next command, run it and skip the LLM batch selector entirely — a chainable step costs
        # ZERO LLM calls. (Probe the chainer only ONCE: it marks the command seen on return, so a
        # second probe would defer; hence we run it here via _gate_and_run rather than re-entering
        # step(), which would re-probe.) The chained command still flows through every gate.
        if self._chain is not None and self.config.deterministic_chaining:
            chained = await _maybe_await(self._chain(stage, stage_tools, self._facts))
            if chained:
                return [await self._gate_and_run(chained, "chain", stage)]

        candidates = await _maybe_await(
            self._select_batch(stage, stage_tools, {"stage": stage}))
        candidates = list(candidates or [])

        # A batch may run at most `stage_concurrency` at once, and never more than the stage's
        # remaining per-stage budget or the run's remaining total budget — so concurrent commands
        # are counted against step_cap/stage_step_cap exactly like serial ones (each still does
        # +1 in the fold below).
        budget = min(self.config.stage_concurrency,
                     self.config.stage_step_cap - self._stage_step_count,
                     self.config.step_cap - self.step_count)

        prefix: list[str] = []
        scope_blocked: Optional[str] = None
        for cand in candidates:
            if len(prefix) >= budget:
                break
            if not cand:
                break
            if self._lint(cand):                                   # lint gate — every command
                break
            if classify(cand, tools=self._tool_list()).tier == 2:  # tier gate — Tier-2 stops fan-out
                break
            if not scope_gate.check_scope(cand, self.config.scope_json).allowed:  # scope gate — every command
                scope_blocked = cand   # remember it so its authorization pause isn't lost below
                break
            prefix.append(cand)

        # Nothing eligible (first candidate was Tier-2 / scope-blocked / lint-flagged, or the
        # selector returned none / DONE): the serial step() produces the correct pause / advance /
        # DONE event (a scope-blocked FIRST candidate pauses there). The chainer was already probed
        # above and deferred, so step()'s re-probe is a harmless no-op (it mutates `seen` only when
        # it returns a command).
        if not prefix:
            return [await self.step()]

        # Run the eligible prefix: exactly one command goes DIRECTLY through the shared gate
        # chokepoint (do NOT re-enter step() and spend a SECOND LLM selection call on the dominant
        # single-command path — the W3/W4 efficiency regression); >= 2 fan out concurrently.
        if len(prefix) == 1:
            events = [await self._gate_and_run(prefix[0], "llm", stage)]
        else:
            events = await self._run_parallel(prefix)

        # A scope-blocked candidate sitting BEHIND the eligible prefix must still raise the operator
        # scope-authorization pause (parity with the serial _run_command path) rather than vanish —
        # unless running the prefix already drove the run terminal or into a pause.
        if (scope_blocked is not None
                and not _terminal(self.status)
                and self.status != RunStatus.PAUSED_CONFIRM):
            sc = scope_gate.check_scope(scope_blocked, self.config.scope_json)
            if not sc.allowed:
                self._pending_command = scope_blocked
                self._pause_kind = "scope"
                self._blocked_hosts = list(sc.blocked_targets)
                self.status = RunStatus.PAUSED_CONFIRM
                events.append(StepEvent(kind="paused", status=self.status, stage=stage,
                                        command=scope_blocked, reason=sc.reason,
                                        pause_kind="scope", blocked_hosts=list(sc.blocked_targets)))
        return events

    async def _run_parallel(self, commands: list[str]) -> list[StepEvent]:
        """Execute an already-gated (lint-clean, Tier-1, in-scope) batch concurrently, bounded by
        `stage_concurrency`, then fold the results in SUBMISSION order.

        Concurrency is only the execution; every command was scope/tier/lint-checked in
        step_batch() before we got here, so no command rides into execution unchecked. Results
        are collected by index and applied in submission order, so findings ordering is
        deterministic and each StepEvent carries its own .command/.result (attribution is
        intrinsic — concurrent distillation downstream can't cross-attribute). Per-result
        bookkeeping (step/stage counters, env-error neutrality, consecutive-failure threshold)
        mirrors _run_command exactly."""
        sem = asyncio.Semaphore(self.config.stage_concurrency)

        async def one(i: int, cmd: str):
            async with sem:
                return i, cmd, await _maybe_await(self._execute(cmd))

        results: list[object] = [None] * len(commands)
        async for i, _cmd, result in as_completed_bounded(
                one(i, c) for i, c in enumerate(commands)):
            results[i] = result

        events: list[StepEvent] = []
        threshold_hit = False
        trip_cmd = None
        trip_result = None
        for i in range(len(commands)):
            command = commands[i]
            result = results[i]
            self.step_count += 1
            self._stage_step_count += 1
            exit_code = getattr(result, "exit_code", 0)
            cls = classify(command, tools=self._tool_list())
            if exit_code != 0 and _is_env_error(exit_code, getattr(result, "output", "") or ""):
                # Environment error — neutral w.r.t. the fatal repeated-failure counter, same as
                # the serial path; surfaced as an executed step so the selector self-corrects.
                events.append(StepEvent(kind="executed", status=self.status, stage=self.stage,
                                        command=command, tier=cls.tier, result=result,
                                        reason="environment_error", selected_by="llm"))
                continue
            if exit_code != 0:
                self._consecutive_failures += 1
                # The whole batch ALREADY executed concurrently — these commands can't be un-run.
                # So keep folding every result (findings, facts, step counts) rather than dropping
                # the rest on a mid-fold break; that would silently lose the output of loud scans
                # that already hit the target and under-count what actually ran. Record that the
                # run is terminal and emit ONE stop marker after the fold.
                if not threshold_hit and self._consecutive_failures >= self.config.failure_threshold:
                    threshold_hit = True
                    trip_cmd = command
                    trip_result = result
            else:
                self._consecutive_failures = 0
                # Same fact chokepoint as the serial path — a fact produced by a BATCHED command
                # is merged here (in submission order) so a later chained step can consume it.
                self._record_facts(command, result)
            events.append(StepEvent(kind="executed", status=self.status, stage=self.stage,
                                    command=command, tier=cls.tier, result=result,
                                    selected_by="llm"))
        if threshold_hit:
            stop_ev = self._stop(RunStatus.ERROR, "repeated_failures")
            stop_ev.command = trip_cmd
            stop_ev.result = trip_result
            events.append(stop_ev)
        return events

    async def confirm(self) -> StepEvent:
        """Operator confirmed the pause — for a Tier-2 step, run it; for a scope pause,
        authorize the new host(s) into the run scope first, then run."""
        if self.status != RunStatus.PAUSED_CONFIRM:
            return StepEvent(kind="noop", status=self.status,
                             reason="not_paused")
        command = self._pending_command or ""
        if self._pause_kind == "scope":
            self._authorize_hosts(self._blocked_hosts)
            self._blocked_hosts = []
        self._pending_command = None
        self._pause_kind = None
        self.status = RunStatus.RUNNING
        return await self._run_command(command)

    def halt(self) -> StepEvent:
        """Operator stop — terminal, whether running or paused."""
        self._pending_command = None
        self._pause_kind = None
        self._blocked_hosts = []
        return self._stop(RunStatus.HALTED, "operator_halt")
