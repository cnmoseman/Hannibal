"""Tier/stage classification for the L3 autopilot engine (ADR 0001, 0003).

Given a shell command, resolve which tool it invokes and report that tool's playbook
`stage` and safety `tier`. The classification is data-driven: it comes from the tool
definitions (`ToolDefinition.stage` / `.tier`), not hardcoded here, so new tools are
tiered by editing their YAML.

Safety default: a command whose binary matches no known tool is Tier 2 (confirm) with no
stage — an unclassified tool is never run unattended.
"""
from __future__ import annotations

from typing import NamedTuple, Optional, Sequence

from src.safeguards.executor import _leading_binary
from src.safeguards.scope_gate import (
    _is_safe_pipe_filter,
    _is_sink_binary,
    _segment_binary,
    _split_pipeline,
)
from src.tools import registry
from src.tools.schema import ToolDefinition

# Ordered playbook stages (ADR 0003). The autopilot loop advances through these in order;
# classify() only reports a tool's stage, it does not own the ordering logic.
STAGES: tuple[str, ...] = (
    "recon",
    "fingerprint",
    "vuln_scan",
    "content_discovery",
    "cms_enum",
    "exploit",
)


class Classification(NamedTuple):
    stage: Optional[str]
    tier: int


# An unknown binary is always Tier 2 (confirm), no stage — the safe default.
UNKNOWN = Classification(stage=None, tier=2)


def resolve_tool(
    command: str, tools: Optional[Sequence[ToolDefinition]] = None
) -> Optional[ToolDefinition]:
    """Resolve the ToolDefinition a command invokes by matching its leading binary.

    Pure binary resolution — the shared primitive behind classify() (which layers the
    pipe-into-sink safety default on top) and the autopilot chainer (which reads the resolved
    tool's `produces`/`consumes`/`chain_template`). Returns None for an empty command or a
    binary that matches no known tool. `tools` defaults to the live registry.
    """
    if tools is None:
        tools = registry.list_tools()
    binary = _leading_binary(command).lower()
    if not binary:
        return None
    for tool in tools:
        if tool.binary and tool.binary.lower() == binary:
            return tool
    return None


def classify(command: str, tools: Optional[Sequence[ToolDefinition]] = None) -> Classification:
    """Classify a command into its (stage, tier).

    `tools` defaults to the live registry; tests inject an explicit list.
    """
    if tools is None:
        tools = registry.list_tools()

    # A downstream pipe stage that is not a read-only text filter is never unattended-runnable:
    # an interpreter sink (`… | bash`, `… | python3 -`) runs upstream output as code (audit S1),
    # and a destructive writer/executor (`… | dd`, `| tee -a …`, `| xargs rm`) drives a local
    # side-effect off a Tier-1 tool's output (audit H1). Classify every DOWNSTREAM segment's
    # binary, not just the leading one, and force the safe default unless it is on the safe-filter
    # allowlist. (The executor's chaining gate hard-blocks these too; this keeps the tier honest
    # for the loop's own gate.)
    for seg in _split_pipeline(command)[1:]:
        b = _segment_binary(seg)
        if _is_sink_binary(b) or not _is_safe_pipe_filter(b):
            return UNKNOWN

    tool = resolve_tool(command, tools)
    if tool is None:
        return UNKNOWN

    return Classification(stage=tool.stage, tier=tool.tier)
