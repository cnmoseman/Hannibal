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

import inspect
import ipaddress
import time as _time
from dataclasses import dataclass
from enum import Enum
from typing import Awaitable, Callable, Optional, Protocol, Sequence, Union

from src.autopilot.classify import STAGES, classify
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
# execute(command) -> a result exposing exit_code. May be sync or async.
Execute = Callable[[str], Union[ExecResult, Awaitable[ExecResult]]]
# lint(command) -> list of issues; empty = clean.
Lint = Callable[[str], list[str]]


@dataclass
class RunConfig:
    engagement_id: str
    target: str
    scope_json: dict
    engagement_type: str = "pentest"
    enabled_tools: Optional[list[str]] = None  # None => all registered tools enabled
    step_cap: int = 20
    stage_step_cap: int = 4  # max commands per stage before force-advancing (anti-churn)
    time_cap_secs: float = 1800.0
    failure_threshold: int = _DEFAULT_FAILURE_THRESHOLD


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


class AutopilotRun:
    def __init__(
        self,
        config: RunConfig,
        *,
        select_step: SelectStep,
        execute: Execute,
        now: Callable[[], float] = _time.monotonic,
        lint: Lint = command_lint.lint_command,
        tools: Optional[Sequence[ToolDefinition]] = None,
    ) -> None:
        self.config = config
        self._select_step = select_step
        self._execute = execute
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

        command = await _maybe_await(self._select_step(stage, stage_tools, {"stage": stage}))
        if not command:
            self._advance_stage()
            return StepEvent(kind="stage_advanced", status=self.status, stage=stage)

        # Per-step command lint — a flagged command is never executed; move past it so a
        # single malformed proposal can't run and can't wedge the stage in a retry loop.
        issues = self._lint(command)
        if issues:
            self._advance_stage()
            return StepEvent(kind="rejected", status=self.status, stage=stage,
                             command=command, reason="lint: " + "; ".join(issues))

        cls = classify(command, tools=self._tool_list())
        if cls.tier == 2:
            # Pause for operator confirm before any active/exploitation step (ADR 0001).
            self._pending_command = command
            self._pause_kind = "tier2"
            self.status = RunStatus.PAUSED_CONFIRM
            return StepEvent(kind="paused", status=self.status, stage=stage,
                             command=command, tier=2, pause_kind="tier2")

        return await self._run_command(command)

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
