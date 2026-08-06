"""Hermetic tests for src.doctor.update.run_update_cycle.

A fake run_fn records every command and returns scripted results; emit collects the step
events. NO real git / uv / pytest / network ever runs. run_diagnostics is stubbed to a
trivial clean report so the cycle's in-process diagnostics step is deterministic and fast.
"""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from src.doctor import update as upd
from src.doctor.model import DoctorReport


@pytest.fixture
def cfg():
    return SimpleNamespace(tools=SimpleNamespace(definitions_dir="tools"))


@pytest.fixture(autouse=True)
def stub_diag(monkeypatch):
    """Deterministic clean diagnostics so the diagnostics step never touches real IO."""
    def fake_diag(profile="fast"):
        return DoctorReport.build(hannibal_version="9.9.9", generated_at="now",
                                  profile="fast", results=[])
    monkeypatch.setattr("src.doctor.update.run_diagnostics", fake_diag)
    return fake_diag


class FakeRunner:
    """Records commands; returns per-command scripted (returncode, stdout, stderr) or raises."""
    def __init__(self, script):
        self.script = script          # list of (predicate, result_or_exc)
        self.calls = []

    def __call__(self, cmd, timeout):
        self.calls.append(list(cmd))
        for pred, res in self.script:
            if pred(cmd):
                if isinstance(res, Exception):
                    raise res
                return SimpleNamespace(returncode=res[0], stdout=res[1], stderr=res[2])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def ran(self, *tokens):
        return any(all(t in " ".join(c) for t in tokens) for c in self.calls)


def _is(cmd, *tokens):
    joined = " ".join(cmd)
    return all(t in joined for t in tokens)


async def _run(run_fn, cfg, skip_pull=False, skip_tests=False):
    events = []
    async def emit(ev):
        events.append(ev)
    result = await upd.run_update_cycle(run_fn=run_fn, emit=emit, cfg=cfg,
                                        skip_pull=skip_pull, skip_tests=skip_tests)
    return events, result


def _statuses(events, step_id):
    return [e["status"] for e in events if e.get("id") == step_id]


async def test_dirty_tree_aborts_before_pull(cfg):
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, " M src/foo.py\n?? new.py\n", "")),
    ])
    events, result = await _run(runner, cfg)
    # git pull must NEVER be invoked on a dirty tree.
    assert not runner.ran("pull")
    guard = [e for e in events if e.get("id") == "preflight_dirty_guard"]
    assert guard[-1]["status"] == "fail"
    assert any("src/foo.py" in ln for ln in guard[-1].get("lines", []))
    assert result["overall"] == "fail"
    assert result["restart_required"] is False


async def test_dirty_guard_excludes_untracked_files(cfg):
    # The guard must ask git to ignore untracked files, so a live box full of
    # untracked runtime data (data/, screenshots, logs) is NOT treated as dirty and
    # the update proceeds to pull.
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),   # clean once untracked excluded
        (lambda c: _is(c, "pull", "--ff-only"), (0, "Already up to date.\n", "")),
    ])
    events, result = await _run(runner, cfg)
    assert runner.ran("status", "--porcelain", "--untracked-files=no")
    assert runner.ran("pull")                                       # not blocked
    assert _statuses(events, "preflight_dirty_guard")[-1] == "ok"


async def test_not_a_git_tree_skips_update_path(cfg):
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (128, "", "not a git repo")),
    ])
    events, result = await _run(runner, cfg)
    assert not runner.ran("pull")
    assert _statuses(events, "git_pull") == ["skip"]
    assert _statuses(events, "uv_sync") == ["skip"]
    # Self-check still runs.
    assert "ok" in _statuses(events, "refresh_tools") or "warn" in _statuses(events, "refresh_tools")
    assert "diagnostics" in {e.get("id") for e in events}


async def test_git_pull_non_ff_stops_cycle(cfg):
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"), (1, "", "fatal: Not possible to fast-forward")),
    ])
    events, result = await _run(runner, cfg)
    assert _statuses(events, "git_pull")[-1] == "fail"
    # Cycle stops: uv sync + diagnostics steps are NOT emitted.
    assert not runner.ran("uv", "sync")
    assert "uv_sync" not in {e.get("id") for e in events if e.get("status") != "running"} \
        or _statuses(events, "uv_sync") == []
    assert result["overall"] == "fail"


async def test_uv_sync_failure_continues_to_diagnostics(cfg):
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"), (0, "Updating abc..def\n", "")),
        (lambda c: _is(c, "uv", "sync"), (1, "", "resolution failed")),
    ])
    events, result = await _run(runner, cfg)
    assert _statuses(events, "uv_sync")[-1] == "fail"
    # Diagnostics still runs after a uv failure (health picture).
    assert "diagnostics" in {e.get("id") for e in events}
    assert result["overall"] == "fail"
    assert result["restart_required"] is True


async def test_git_pull_timeout_fails_step(cfg):
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"),
         subprocess.TimeoutExpired(cmd="git pull", timeout=120)),
    ])
    events, result = await _run(runner, cfg)
    assert _statuses(events, "git_pull")[-1] == "fail"
    assert "timed out" in [e for e in events if e.get("id") == "git_pull"][-1]["detail"]
    assert result["overall"] == "fail"


async def test_happy_path_ordering_and_restart(cfg):
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "rev-parse", "HEAD"), (0, "oldsha\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"), (0, "Updating abc..def\n", "")),
        (lambda c: _is(c, "uv", "sync"), (0, "Resolved 1 package\n", "")),
        (lambda c: _is(c, "diff", "--name-only"), (0, "src/foo.py\n", "")),  # backend-only change
        (lambda c: _is(c, "pytest"), (0, "5 passed\n", "")),
    ])
    events, result = await _run(runner, cfg)
    # Terminal-status ordering of the steps. Frontend build is present but SKIPPED
    # because the pull touched no frontend/ path.
    order = [e["id"] for e in events if e.get("status") not in ("running",)]
    assert order == ["preflight_dirty_guard", "git_pull", "uv_sync", "frontend_build",
                     "refresh_tools", "diagnostics", "fast_pytest"]
    assert _statuses(events, "frontend_build") == ["skip"]
    assert not runner.ran("npm")
    assert result["overall"] == "pass"
    assert result["restart_required"] is True
    assert _statuses(events, "fast_pytest")[-1] == "ok"


async def test_frontend_build_runs_when_frontend_changed(cfg):
    # A pull that touches frontend/ triggers npm ci + npm run build, and the step passes.
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "rev-parse", "HEAD"), (0, "oldsha\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"), (0, "Updating abc..def\n", "")),
        (lambda c: _is(c, "uv", "sync"), (0, "", "")),
        (lambda c: _is(c, "diff", "--name-only"), (0, "frontend/src/App.tsx\nsrc/foo.py\n", "")),
        (lambda c: _is(c, "npm", "ci"), (0, "added 1 package\n", "")),
        (lambda c: _is(c, "npm", "run", "build"), (0, "vite build done\n", "")),
    ])
    events, result = await _run(runner, cfg, skip_tests=True)
    assert runner.ran("npm", "--prefix", "frontend", "ci")
    assert runner.ran("npm", "--prefix", "frontend", "run", "build")
    assert _statuses(events, "frontend_build")[-1] == "ok"
    assert result["overall"] == "pass"


async def test_frontend_build_missing_npm_warns_not_fails(cfg):
    # npm absent (backend-only box) must NOT hard-fail the maintenance cycle.
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "rev-parse", "HEAD"), (0, "oldsha\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"), (0, "Updating abc..def\n", "")),
        (lambda c: _is(c, "uv", "sync"), (0, "", "")),
        (lambda c: _is(c, "diff", "--name-only"), (0, "frontend/src/App.tsx\n", "")),
        (lambda c: _is(c, "npm", "ci"), FileNotFoundError("npm not found")),
    ])
    events, result = await _run(runner, cfg, skip_tests=True)
    assert _statuses(events, "frontend_build")[-1] == "warn"
    assert result["overall"] == "pass"


async def test_frontend_build_failure_fails_cycle(cfg):
    # A real build error fails the cycle (the served bundle would be stale/broken).
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "rev-parse", "HEAD"), (0, "oldsha\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"), (0, "Updating abc..def\n", "")),
        (lambda c: _is(c, "uv", "sync"), (0, "", "")),
        (lambda c: _is(c, "diff", "--name-only"), (0, "frontend/vite.config.ts\n", "")),
        (lambda c: _is(c, "npm", "ci"), (0, "", "")),
        (lambda c: _is(c, "npm", "run", "build"), (1, "", "vite: build error")),
    ])
    events, result = await _run(runner, cfg, skip_tests=True)
    assert _statuses(events, "frontend_build")[-1] == "fail"
    assert result["overall"] == "fail"
    # Diagnostics still runs after a build failure (health picture).
    assert "diagnostics" in {e.get("id") for e in events}


async def test_skip_tests_marks_pytest_skip(cfg):
    runner = FakeRunner([
        (lambda c: _is(c, "rev-parse", "--is-inside-work-tree"), (0, "true\n", "")),
        (lambda c: _is(c, "status", "--porcelain"), (0, "", "")),
        (lambda c: _is(c, "pull", "--ff-only"), (0, "Already up to date.\n", "")),
        (lambda c: _is(c, "uv", "sync"), (0, "", "")),
    ])
    events, result = await _run(runner, cfg, skip_tests=True)
    assert not runner.ran("pytest")
    assert _statuses(events, "fast_pytest") == ["skip"]
    # "Already up to date" + uv no-op -> no restart needed.
    assert result["restart_required"] is False


def test_plan_step_ids_partial_cycles():
    assert upd.plan_step_ids() == ["preflight_dirty_guard", "git_pull", "uv_sync",
                                   "frontend_build", "refresh_tools", "diagnostics",
                                   "fast_pytest"]
    assert "git_pull" not in upd.plan_step_ids(skip_pull=True)
    assert "frontend_build" not in upd.plan_step_ids(skip_pull=True)
    assert "fast_pytest" not in upd.plan_step_ids(skip_tests=True)
