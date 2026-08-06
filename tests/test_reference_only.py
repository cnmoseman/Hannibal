"""Tests for reference-only tools (runnable: false, e.g. mimikatz): the registry
flag, the leading-binary extraction, and that the executor identifies them as
non-runnable.
"""
from src.safeguards import executor
from src.tools import registry as tool_registry


def setup_module():
    tool_registry.load_all("./tools")


def test_mimikatz_is_non_runnable():
    nr = tool_registry.non_runnable_binaries()
    assert "mimikatz" in nr


def test_runnable_tools_not_in_set():
    nr = tool_registry.non_runnable_binaries()
    # Ordinary tools stay runnable.
    assert "nmap" not in nr
    # The pwsh Windows tools are runnable (via pwsh), NOT reference-only.
    assert "pwsh" not in nr


def test_leading_binary_strips_wrappers_and_flags():
    assert executor._leading_binary("mimikatz \"sekurlsa::logonpasswords\"") == "mimikatz"
    assert executor._leading_binary("sudo -S mimikatz exit") == "mimikatz"
    assert executor._leading_binary("proxychains nmap -sV 10.0.0.1") == "nmap"
    assert executor._leading_binary("") == ""


def test_mimikatz_command_flagged_blockable():
    # The exact check the executor performs before running a command.
    nr = tool_registry.non_runnable_binaries()
    cmd = 'mimikatz "privilege::debug" "sekurlsa::logonpasswords" exit'
    assert executor._leading_binary(cmd).lower() in nr
