"""Deterministic I/O-typed tool chaining for the L3 autopilot (W4).

A run-scoped, LLM-free first-try selector. When a previously executed tool's typed output
unambiguously implies the next tool for the CURRENT stage, this builds that command directly;
otherwise it returns None and the existing LLM selector runs unchanged. The command it returns
is a plain string that flows through the SAME lint -> classify(tier gate) -> scope gate path as
an LLM-chosen one, so chaining can never bypass the Tier-2 confirm-pause or the scope gate.

`make_chain_step(scope_json)` returns a `chain(stage, allowed_tools, facts)` closure that fires
ONLY when ALL hold (the conservative ambiguity rule):
  1. exactly ONE enabled tool in `allowed_tools` `consumes` a typed kind present in `facts`,
  2. that tool has a `chain_template`,
  3. every `{placeholder}` in the template is fillable from scope + validated facts, and
  4. the exact filled command has not already been emitted this run (per-run dedup, anti-loop).
Otherwise it returns None. Placeholders are filled ONLY from strictly validated tokens (via
src/autopilot/typed_output.py) and scope values — never from raw tool output.

Clean-room: typing tool I/O to auto-chain is an uncopyrightable idea; the field names, the
ambiguity rule, the fillable set and the dedup are written from scratch against Hannibal's own
ToolDefinition + staged-playbook loop.
"""
from __future__ import annotations

import re
from typing import Callable, Optional, Sequence

from src.autopilot.loop import derive_target
from src.tools import registry
from src.tools.schema import ToolDefinition

# chain(stage, allowed_tool_names, facts) -> a concrete command, or None to defer to the LLM.
ChainStep = Callable[[str, list[str], dict], Optional[str]]

_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _fillable(scope_json: dict, facts: dict) -> dict[str, str]:
    """Build the placeholder->value map from scope + validated facts ONLY.

    {wordlist} is intentionally NOT provided (no validated source), so a template needing one is
    unfillable and defers to the LLM. Fact values were already whitelist-validated by typed_output.
    """
    out: dict[str, str] = {}
    target = derive_target(scope_json)
    if target:
        out["target"] = target
    domains = scope_json.get("domains") or []
    if domains:
        out["domain"] = domains[0]
    urls = facts.get("http_urls") or []
    if urls:
        out["url"] = urls[0]
    ports = facts.get("open_ports") or []
    if ports:
        out["ports"] = ",".join(ports)
    return out


def make_chain_step(
    scope_json: dict, tools: Optional[Sequence[ToolDefinition]] = None
) -> ChainStep:
    """Return a run-scoped `chain(stage, allowed_tools, facts)` closure (see module docstring).

    `tools` defaults to the live registry (resolved per call so a live edit is seen); tests inject
    an explicit list. The closure owns a per-run `_seen` set so the same command is chained at
    most once, which stops a stage from re-emitting the same obvious command in a loop.
    """
    seen: set[str] = set()

    def chain(stage: str, allowed_tools: list[str], facts: dict) -> Optional[str]:
        tool_list = tools if tools is not None else registry.list_tools()
        by_name = {t.name: t for t in tool_list}

        # Enabled stage tools that consume a typed kind currently present (and non-empty) in facts.
        consumers = [
            t for name in allowed_tools
            if (t := by_name.get(name)) is not None
            and any(facts.get(k) for k in t.consumes)
        ]
        if len(consumers) != 1:            # 0 or >=2 => ambiguous -> LLM decides
            return None

        tool = consumers[0]
        if not tool.chain_template:        # no canonical chain command -> LLM decides
            return None

        fill = _fillable(scope_json, facts)
        needed = set(_PLACEHOLDER.findall(tool.chain_template))
        if not needed.issubset(fill.keys()):   # a placeholder we can't safely fill -> LLM decides
            return None

        command = tool.chain_template.format(**{k: fill[k] for k in needed})
        if command in seen:                # already chained this run -> LLM decides (anti-loop)
            return None
        seen.add(command)
        return command

    return chain
