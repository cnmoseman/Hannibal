"""Hermetic unit tests for src.doctor.run_diagnostics.

The tool registry is seeded directly (no disk load, no network) and `which_fn` is a fake,
so no real binary resolution or subprocess ever happens. Runtime checks are exercised
against a tmp config + tmp sqlite via monkeypatch so config/DB/data-writable pass without
touching the real tree.
"""
from __future__ import annotations

import pytest

from src.doctor import run_diagnostics
from src.doctor.checks.tools import run_tools_checks
from src.doctor.model import Status
from src.tools import registry as reg
from src.tools.schema import ToolDefinition

# Part of the fast, hermetic smoke subset the Doctor's "Update & verify" cycle runs
# (pytest -m doctor_smoke) to confirm the health machinery itself still works.
pytestmark = pytest.mark.doctor_smoke


def _tool(name, binary=None, platform="linux", runnable=True, gui=False):
    return ToolDefinition(name=name, purpose="t", binary=binary or name,
                          platform=platform, runnable=runnable, gui=gui)


@pytest.fixture(autouse=True)
def seeded_registry():
    """A deterministic in-memory registry: one normal CLI tool, a GUI tool, a windows
    tool, and a reference-only tool. Cleared before + after each test."""
    reg._registry.clear()
    reg._errors.clear()
    for t in [
        _tool("nmap", "nmap"),
        _tool("burpsuite", "burpsuite", gui=True),
        _tool("rubeus", "Rubeus.exe", platform="windows"),
        _tool("mimikatz", "mimikatz", runnable=False),
    ]:
        reg._registry[t.name] = t
    yield
    reg._registry.clear()
    reg._errors.clear()


def _by_id(report, cid):
    return next(r for r in report.results if r.id == cid)


def _tools_only(which):
    return run_diagnostics(profile="fast", only=["tools"], which_fn=which)


def test_all_present_no_fail():
    # Every runnable linux/gui binary resolves.
    report = _tools_only(lambda b: f"/usr/bin/{b}")
    tool_rows = [r for r in report.results if r.group == "tools"]
    assert all(r.status != Status.fail for r in tool_rows)
    # nmap OK, burpsuite OK (present), windows + reference SKIP.
    assert _by_id(report, "tools.nmap").status == Status.ok
    assert _by_id(report, "tools.burpsuite").status == Status.ok
    assert _by_id(report, "tools.rubeus").status == Status.skip
    assert _by_id(report, "tools.mimikatz").status == Status.skip


def test_missing_runnable_tool_fails_with_fix():
    # nmap absent -> FAIL with a fix hint; overall report fails.
    def which(b):
        return None if b == "nmap" else f"/usr/bin/{b}"
    report = _tools_only(which)
    row = _by_id(report, "tools.nmap")
    assert row.status == Status.fail
    assert row.fix and "nmap" in row.fix
    assert report.summary["fail"] >= 1
    assert report.exit_code == 1


def test_gui_absent_is_warn_not_fail():
    def which(b):
        return None if b == "burpsuite" else f"/usr/bin/{b}"
    report = _tools_only(which)
    assert _by_id(report, "tools.burpsuite").status == Status.warn


def test_windows_and_reference_skip_even_when_absent():
    # which returns None for everything; windows + reference-only must still be SKIP not FAIL.
    report = _tools_only(lambda b: None)
    assert _by_id(report, "tools.rubeus").status == Status.skip
    assert _by_id(report, "tools.mimikatz").status == Status.skip


def test_malformed_yaml_surfaces_as_fail():
    reg._errors["broken.yaml"] = "mapping values are not allowed here"
    report = _tools_only(lambda b: f"/usr/bin/{b}")
    row = _by_id(report, "tools.registry_error.broken.yaml")
    assert row.status == Status.fail
    assert "broken.yaml" in row.label


def test_summary_counts_total_matches_rows():
    report = _tools_only(lambda b: f"/usr/bin/{b}")
    tool_rows = [r for r in report.results if r.group == "tools"]
    # 4 seeded tools, no registry errors.
    assert len(tool_rows) == 4
    assert report.summary["total"] == len(report.results)


def _seed_only(tool):
    reg._registry.clear()
    reg._errors.clear()
    reg._registry[tool.name] = tool


def test_opt_tool_detected_by_invocation_path():
    # An /opt tool invoked by absolute path is PRESENT when its script exists on disk,
    # even though `which` never resolves a binary of that name.
    t = ToolDefinition(name="omnispray", purpose="p", binary="omnispray.py",
                       invocations=[{"description": "run",
                                     "template": "/opt/Omnispray/.venv/bin/python /opt/Omnispray/omnispray.py --list-modules"}])
    _seed_only(t)
    rows = run_tools_checks(which_fn=lambda _b: None,
                            exists_fn=lambda p: p == "/opt/Omnispray/omnispray.py")
    row = next(r for r in rows if r.id == "tools.omnispray")
    assert row.status == Status.ok
    assert "/opt/Omnispray/omnispray.py" in row.detail


def test_opt_tool_missing_uses_install_hint():
    t = ToolDefinition(name="omnispray", purpose="p", binary="omnispray.py",
                       install="git clone … /opt/Omnispray",
                       invocations=[{"description": "run",
                                     "template": "/opt/Omnispray/.venv/bin/python /opt/Omnispray/omnispray.py"}])
    _seed_only(t)
    rows = run_tools_checks(which_fn=lambda _b: None, exists_fn=lambda _p: False)
    row = next(r for r in rows if r.id == "tools.omnispray")
    assert row.status == Status.fail
    assert row.fix == "git clone … /opt/Omnispray"          # not the generic apt hint


def test_install_hint_overrides_generic_apt_fix():
    t = ToolDefinition(name="dradis", purpose="p", binary="dradis",
                       install="sudo apt install dradis")
    _seed_only(t)
    rows = run_tools_checks(which_fn=lambda _b: None, exists_fn=lambda _p: False)
    row = next(r for r in rows if r.id == "tools.dradis")
    assert row.status == Status.fail
    assert row.fix == "sudo apt install dradis"


def test_wordlist_arg_path_is_not_an_install_marker():
    # An absolute path that is a mere ARG (a wordlist), not the executable, must NOT be
    # treated as the tool's install marker — otherwise an existing /usr/share file would
    # false-positive an absent tool.
    t = ToolDefinition(name="ffuf", purpose="p", binary="ffuf",
                       invocations=[{"description": "fuzz",
                                     "template": "ffuf -w /usr/share/wordlists/x.txt -u {url}"}])
    _seed_only(t)
    rows = run_tools_checks(which_fn=lambda _b: None, exists_fn=lambda _p: True)  # wordlist "exists"
    row = next(r for r in rows if r.id == "tools.ffuf")
    assert row.status == Status.fail                        # ffuf itself not on PATH


def test_runtime_checks_hermetic(tmp_path, monkeypatch):
    """Point config + DB at tmp paths so runtime.config/database/data_dir pass, and stub
    the embedder self-test to control the WARN/OK outcome — all offline."""
    from types import SimpleNamespace
    from src import database

    db = tmp_path / "t.db"
    database.init_db(str(db))
    cfg = SimpleNamespace(
        database=SimpleNamespace(path=str(db)),
        tools=SimpleNamespace(definitions_dir=str(tmp_path / "tools")),
    )
    monkeypatch.setattr("src.doctor.checks.runtime.get_config", lambda: cfg, raising=False)
    # get_config is imported lazily inside _check_config; patch the source too.
    monkeypatch.setattr("src.config.get_config", lambda: cfg)
    monkeypatch.setenv("HANNIBAL_DISABLE_INTEL_RAG", "1")   # embedder -> SKIP, deterministic

    report = run_diagnostics(profile="fast", only=["runtime"], which_fn=lambda b: None)
    ids = {r.id: r for r in report.results}
    assert ids["runtime.config"].status == Status.ok
    assert ids["runtime.database"].status == Status.ok
    assert ids["runtime.data_dir"].status == Status.ok
    assert ids["runtime.embedder"].status == Status.skip
