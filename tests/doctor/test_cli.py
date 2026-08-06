"""Hermetic tests for the hannibal-doctor CLI.

The registry is seeded in memory (no disk load, no network) and only the 'tools'
group is exercised, so the CLI's exit-code contract and output format are verified
without touching config/DB or resolving real binaries.
"""
from __future__ import annotations

import json

import pytest

from src.doctor import cli
from src.tools import registry as reg
from src.tools.schema import ToolDefinition

# Part of the fast confidence subset the Doctor's update cycle runs.
pytestmark = pytest.mark.doctor_smoke


def _tool(name, binary=None, platform="linux", runnable=True, gui=False):
    return ToolDefinition(name=name, purpose="t", binary=binary or name,
                          platform=platform, runnable=runnable, gui=gui)


@pytest.fixture(autouse=True)
def clean_registry():
    reg._registry.clear()
    reg._errors.clear()
    yield
    reg._registry.clear()
    reg._errors.clear()


def _seed(*tools):
    for t in tools:
        reg._registry[t.name] = t


def test_cli_exits_zero_when_nothing_fails(capsys):
    # Reference-only + windows tools are SKIPPED, never failed — a clean run.
    _seed(_tool("mimikatz", runnable=False), _tool("rubeus", "Rubeus.exe", platform="windows"))
    code = cli.main(["--only", "tools"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Hannibal Doctor" in out
    assert "PASS" in out
    assert "mimikatz" in out


def test_cli_exits_one_on_a_registry_error(capsys):
    # A malformed tool YAML surfaces as a FAIL row -> non-zero exit for CI to catch.
    _seed(_tool("mimikatz", runnable=False))
    reg._errors["broken.yaml"] = "bad yaml"
    code = cli.main(["--only", "tools"])
    out = capsys.readouterr().out
    assert code == 1
    assert "registry" in out.lower()


def test_cli_json_output_is_valid_and_carries_summary(capsys):
    _seed(_tool("mimikatz", runnable=False))
    code = cli.main(["--only", "tools", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["summary"]["fail"] == 0
    assert data["profile"] == "fast"
    assert isinstance(data["results"], list)
