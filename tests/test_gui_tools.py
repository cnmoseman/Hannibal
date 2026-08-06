"""Tests for graphical desktop tools (gui: true, e.g. burpsuite): the schema flag,
the registry set, and that the executor *opens* them detached (returning at once)
instead of streaming — with a clear message when there's no display to draw on.
"""
import asyncio

from src.agents import graph
from src.safeguards import executor
from src.tools import registry as tool_registry
from src.tools.schema import ToolDefinition


def setup_module():
    tool_registry.load_all("./tools")


# ── schema ────────────────────────────────────────────────────────────────────
def test_gui_field_defaults_false():
    t = ToolDefinition(name="x", purpose="p", binary="x")
    assert t.gui is False


def test_gui_field_parses_true():
    t = ToolDefinition(name="x", purpose="p", binary="x", gui=True)
    assert t.gui is True


# ── registry ──────────────────────────────────────────────────────────────────
def test_gui_binaries_are_flagged():
    g = tool_registry.gui_binaries()
    for b in ("burpsuite", "wireshark", "zaproxy", "ghidra", "armitage", "legion"):
        assert b in g, f"{b} should be gui-flagged"


def test_non_gui_tools_excluded():
    g = tool_registry.gui_binaries()
    assert "nmap" not in g          # ordinary CLI tool
    assert "mimikatz" not in g      # reference-only, not gui


# ── router: 'open <gui tool>' → launch command ────────────────────────────────
def test_gui_launch_request_matches():
    assert graph._gui_launch_request("open wireshark to capture on eth0") == "wireshark &"
    assert graph._gui_launch_request("launch burpsuite") == "burpsuite &"
    assert graph._gui_launch_request("start ghidra please") == "ghidra &"
    assert graph._gui_launch_request("can you run legion for me") == "legion &"


def test_gui_launch_request_ignores_non_gui():
    # A launch verb with no gui tool named must NOT trigger a launch.
    assert graph._gui_launch_request("scan 10.0.0.5 for open ports") is None
    assert graph._gui_launch_request("run an nmap scan on 10.0.0.5") is None
    # A gui tool named without a launch verb is not a launch request either.
    assert graph._gui_launch_request("what is wireshark") is None


# ── executor: detached launch ─────────────────────────────────────────────────
class _FakeProc:
    returncode = 0

    async def wait(self):
        return 0


def _drain(agen):
    async def run():
        return "".join([chunk async for chunk in agen])
    return asyncio.run(run())


def test_launch_gui_no_display_reports_and_does_not_spawn(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setattr(executor.audit_trail, "record_executed", lambda *a, **k: None)

    spawned = []

    async def _no_spawn(*a, **k):  # must NOT be called
        spawned.append((a, k))
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _no_spawn)

    out = _drain(executor._launch_gui("burpsuite &", "eng", "agent", "burpsuite"))
    assert "[GUI]" in out
    assert "no display" in out.lower()
    assert spawned == []  # nothing launched without a screen


def test_launch_gui_with_display_spawns_detached(monkeypatch):
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(executor.audit_trail, "record_executed", lambda *a, **k: None)

    calls = []

    async def _fake_spawn(*a, **k):
        calls.append((a, k))
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn)

    out = _drain(executor._launch_gui("burpsuite &", "eng", "agent", "burpsuite"))
    assert "Launched burpsuite" in out
    assert len(calls) == 1
    # The shell command must background+detach and must not double the trailing '&'.
    shell_cmd = calls[0][0][2]  # (_SHELL, "-c", run_command)
    assert "nohup burpsuite" in shell_cmd
    assert shell_cmd.rstrip().endswith("&")
    assert "burpsuite &  >/dev/null" not in shell_cmd  # trailing '&' was stripped first
    assert calls[0][1].get("start_new_session") is True
