"""Pre-run authorization gate for the L3 autopilot (ADR 0002 + 0006).

Pure logic: turn an engagement's scope_json into a pre-run preview the operator confirms,
and validate the typed authorization phrase. Out-of-scope is never authorizable — scope is
the authority; the phrase is only an intent signal layered on top.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from src.autopilot.loop import allowed_stages, derive_target
from src.safeguards import scope_gate
from src.tools import registry
from src.tools.schema import ToolDefinition


# The themed intent-to-proceed oath an operator types to authorize a run. It does not bind
# to a specific target (scope_gate is the authority for "which target"); it is a deliberate
# confirmation that the operator means to unleash the autonomous engine.
AUTHORIZATION_PHRASE = "Hannibal ad portas"


@dataclass
class Preview:
    target: str
    in_scope: bool
    scope_reason: str
    engagement_type: str
    tier_ceiling: int
    stages: list[str]
    tools_to_run: list[str]
    step_cap: int
    time_cap_secs: float
    auth_phrase: str = AUTHORIZATION_PHRASE


def tier_ceiling(engagement_type: Optional[str]) -> int:
    """Highest tier this engagement may reach (ADR 0006). vuln_assessment = Tier 1 only."""
    return 1 if engagement_type == "vuln_assessment" else 2


def build_preview(
    scope_json: dict,
    *,
    step_cap: int = 20,
    time_cap_secs: float = 1800.0,
    tools: Optional[Sequence[ToolDefinition]] = None,
) -> Preview:
    """Resolve the pre-run summary the operator authorizes against."""
    tool_list = list(tools) if tools is not None else registry.list_tools()
    etype = scope_json.get("engagement_type") or "pentest"
    target = derive_target(scope_json) or ""
    stages = allowed_stages(etype)

    if not target:
        in_scope, reason = False, "No target resolved from engagement scope."
    else:
        result = scope_gate.check_scope(target, scope_json)
        in_scope, reason = result.allowed, result.reason

    enabled = scope_json.get("tools")  # None => all
    def _enabled(name: str) -> bool:
        return enabled is None or name in enabled

    tools_to_run = [t.name for t in tool_list
                    if t.stage in stages and _enabled(t.name)]

    return Preview(
        target=target,
        in_scope=in_scope,
        scope_reason=reason,
        engagement_type=etype,
        tier_ceiling=tier_ceiling(etype),
        stages=stages,
        tools_to_run=tools_to_run,
        step_cap=step_cap,
        time_cap_secs=time_cap_secs,
    )


def _norm(s: str) -> str:
    return " ".join((s or "").split()).lower()


def authorize_phrase(phrase: str) -> bool:
    """True when the typed phrase matches the themed authorization oath
    (case/whitespace-insensitive)."""
    return _norm(phrase) == _norm(AUTHORIZATION_PHRASE)
