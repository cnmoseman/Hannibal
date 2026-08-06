"""Slice 4 — pre-run authorization gate (ADR 0002 + 0006).

The gate is pure: given an engagement's scope_json it produces a preview (target, in-scope
proof, tier ceiling, the tools that will actually run, budgets), and validates the typed
authorization phrase. Out-of-scope is not authorizable.
"""
from __future__ import annotations

from src.autopilot.gate import build_preview, authorize_phrase, AUTHORIZATION_PHRASE
from src.tools.schema import ToolDefinition


def _tool(name, stage, tier):
    return ToolDefinition(name=name, purpose="t", binary=name, stage=stage, tier=tier)


TOOLS = [
    _tool("whatweb", "fingerprint", 1),
    _tool("nuclei", "vuln_scan", 1),
    _tool("sqlmap", "exploit", 2),
]

PENTEST = {"domains": ["target.local"], "ips": [], "cidrs": [], "time_window": None,
           "engagement_type": "pentest", "tools": ["whatweb", "nuclei", "sqlmap"]}


def test_preview_in_scope_target_and_budgets():
    p = build_preview(PENTEST, step_cap=15, time_cap_secs=900, tools=TOOLS)
    assert p.target == "target.local"
    assert p.in_scope is True
    assert p.step_cap == 15 and p.time_cap_secs == 900


def test_preview_tier_ceiling_pentest_is_2():
    p = build_preview(PENTEST, tools=TOOLS)
    assert p.tier_ceiling == 2
    assert "exploit" in p.stages


def test_preview_tier_ceiling_vuln_assessment_is_1():
    scope = {**PENTEST, "engagement_type": "vuln_assessment"}
    p = build_preview(scope, tools=TOOLS)
    assert p.tier_ceiling == 1
    assert "exploit" not in p.stages
    # exploit-stage tools are not part of what will run
    assert "sqlmap" not in p.tools_to_run


def test_preview_tools_to_run_respects_enabled_list():
    scope = {**PENTEST, "tools": ["whatweb"]}  # only whatweb enabled
    p = build_preview(scope, tools=TOOLS)
    assert p.tools_to_run == ["whatweb"]


def test_preview_out_of_scope_when_no_target():
    scope = {"domains": [], "ips": [], "cidrs": [], "engagement_type": "pentest"}
    p = build_preview(scope, tools=TOOLS)
    assert p.target == ""
    assert p.in_scope is False


def test_authorize_phrase_matches_oath_case_and_space_insensitively():
    assert authorize_phrase(AUTHORIZATION_PHRASE) is True
    assert authorize_phrase("hannibal ad portas") is True
    assert authorize_phrase("  Hannibal   ad  portas  ") is True


def test_authorize_phrase_rejects_mismatch_and_empty():
    assert authorize_phrase("wrong") is False
    assert authorize_phrase("") is False
    assert authorize_phrase("target.local") is False


def test_preview_includes_auth_phrase():
    p = build_preview(PENTEST, tools=TOOLS)
    assert p.auth_phrase == AUTHORIZATION_PHRASE
