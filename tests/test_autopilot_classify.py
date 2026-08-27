"""Slice 1 — tier/stage classification for the L3 autopilot engine.

Behavior under test (public surface): given a shell command, classify() resolves the
tool it invokes and returns its (stage, tier). Unknown tools default to Tier 2 (confirm),
per ADR 0001. Tier/stage come from the tool definitions, so tests inject a tool list
rather than touching the live registry.
"""
from __future__ import annotations

from src.tools.schema import ToolDefinition
from src.autopilot.classify import classify


def _tool(name: str, binary: str, stage: str | None, tier: int) -> ToolDefinition:
    return ToolDefinition(
        name=name, purpose="t", binary=binary, stage=stage, tier=tier
    )


def test_known_tier1_tool_returns_its_stage_and_tier():
    tools = [_tool("httpx", "httpx", "recon", 1)]
    result = classify("httpx -u https://target.local", tools=tools)
    assert result.stage == "recon"
    assert result.tier == 1


def test_unknown_binary_defaults_to_tier2_no_stage():
    tools = [_tool("httpx", "httpx", "recon", 1)]
    result = classify("sqlmap -u https://target.local/p?id=1 --batch", tools=tools)
    assert result.stage is None
    assert result.tier == 2


def test_resolves_binary_through_sudo_wrapper():
    tools = [_tool("nikto", "nikto", "vuln_scan", 1)]
    result = classify("sudo -S nikto -h https://target.local", tools=tools)
    assert result.stage == "vuln_scan"
    assert result.tier == 1


def test_empty_command_is_tier2_no_stage():
    assert classify("", tools=[]) == (None, 2)


def test_known_tier2_exploit_tool():
    tools = [_tool("sqlmap", "sqlmap", "exploit", 2)]
    result = classify("sqlmap -u https://target.local/p?id=1 --batch", tools=tools)
    assert result.stage == "exploit"
    assert result.tier == 2


def test_tooldefinition_tier_defaults_to_2():
    # An unclassified tool must never be unattended-runnable by default.
    t = ToolDefinition(name="mystery", purpose="p", binary="mystery")
    assert t.tier == 2
    assert t.stage is None


def test_pipe_into_interpreter_is_never_unattended_runnable():
    # A known Tier-1 tool piping into a shell (audit S1) must NOT inherit tier 1 — the
    # downstream interpreter would run target-controlled output as code. Force the safe default.
    tools = [_tool("httpx", "httpx", "recon", 1)]
    result = classify("httpx -u https://target.local | bash", tools=tools)
    assert result.stage is None
    assert result.tier == 2
    # A pipe into a benign filter keeps the leading tool's classification.
    assert classify("httpx -u https://target.local | grep 200", tools=tools) == ("recon", 1)


def test_tooldefinition_rejects_out_of_range_tier():
    import pytest
    with pytest.raises(ValueError):
        ToolDefinition(name="bad", purpose="p", binary="bad", tier=3)
