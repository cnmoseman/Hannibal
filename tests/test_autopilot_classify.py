"""Slice 1 — tier/stage classification for the L3 autopilot engine.

Behavior under test (public surface): given a shell command, classify() resolves the
tool it invokes and returns its (stage, tier). Unknown tools default to Tier 2 (confirm),
per ADR 0001. Tier/stage come from the tool definitions, so tests inject a tool list
rather than touching the live registry.
"""
from __future__ import annotations

from src.tools.schema import ToolDefinition
from src.autopilot.classify import classify, resolve_tool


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
    # A pipe into a benign read-only filter keeps the leading tool's classification.
    assert classify("httpx -u https://target.local | grep 200", tools=tools) == ("recon", 1)


def test_pipe_into_destructive_downstream_is_never_unattended_runnable():
    # audit H1: a Tier-1 tool piped into a destructive writer/executor (dd/tee/xargs/rm — not an
    # interpreter, so the old sink denylist missed it) must NOT inherit tier 1. The allowlist
    # forces the safe default for any downstream binary that is not a read-only text filter.
    tools = [_tool("nmap", "nmap", "recon", 1)]
    assert classify("nmap -sV target.local | dd of=/dev/sda", tools=tools) == (None, 2)
    assert classify("nmap target.local | tee -a /root/.ssh/authorized_keys", tools=tools) == (
        None, 2)
    assert classify("nmap target.local | xargs rm -rf /tmp", tools=tools) == (None, 2)
    # An unknown downstream tool is also not unattended-runnable (allowlist, not denylist).
    assert classify("nmap target.local | httpx", tools=tools) == (None, 2)
    # A multi-stage read-only filter chain keeps the leading tool's classification.
    assert classify("nmap target.local | grep open | sort -u", tools=tools) == ("recon", 1)


def test_tooldefinition_rejects_out_of_range_tier():
    import pytest
    with pytest.raises(ValueError):
        ToolDefinition(name="bad", purpose="p", binary="bad", tier=3)


# ---- resolve_tool (W4: shared binary-resolution primitive) --------------------
def test_resolve_tool_returns_matching_definition():
    nmap = _tool("nmap", "nmap", "recon", 1)
    tools = [nmap, _tool("whatweb", "whatweb", "fingerprint", 1)]
    assert resolve_tool("nmap -sV target.local", tools=tools) is nmap


def test_resolve_tool_none_for_unknown_binary():
    tools = [_tool("nmap", "nmap", "recon", 1)]
    assert resolve_tool("masscan -p80 target.local", tools=tools) is None


def test_resolve_tool_none_for_empty_command():
    assert resolve_tool("", tools=[_tool("nmap", "nmap", "recon", 1)]) is None


def test_resolve_tool_resolves_through_sudo_wrapper():
    nikto = _tool("nikto", "nikto", "vuln_scan", 1)
    assert resolve_tool("sudo -S nikto -h https://target.local", tools=[nikto]) is nikto


def test_resolve_tool_exposes_chaining_fields():
    whatweb = ToolDefinition(name="whatweb", purpose="t", binary="whatweb", stage="fingerprint",
                             tier=1, consumes=["http_urls"], produces=["cms"],
                             chain_template="whatweb {url}")
    got = resolve_tool("whatweb http://target.local/", tools=[whatweb])
    assert got.consumes == ["http_urls"] and got.produces == ["cms"]
    assert got.chain_template == "whatweb {url}"
