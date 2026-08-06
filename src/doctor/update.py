"""Doctor update / self-heal cycle — the ordered, streamed maintenance step machine.

`run_update_cycle` walks a fixed sequence of steps, emitting a step event before and
after each, and returns a final `{overall, restart_required, report, summary}`. All IO
is injected:

  * run_fn(cmd: list[str], timeout: float) -> object with .returncode/.stdout/.stderr,
    and MAY raise subprocess.TimeoutExpired. Blocking subprocesses are offloaded with
    asyncio.to_thread so the caller's SSE stream keeps flushing.
  * emit(event: dict) — called for every step frame; may be sync or async.

Safety is the whole point: the dirty-tree guard is a hard abort BEFORE any pull; the
tool NEVER stashes/resets/discards operator changes; git pull is --ff-only only; every
subprocess is bounded and killed on timeout by the route's run_fn; nothing here restarts
or kills the server. See the module docstring in src/api/routes/doctor.py for the wiring.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
import subprocess
from typing import Any, Awaitable, Callable

from src.doctor import run_diagnostics

log = logging.getLogger(__name__)

RunFn = Callable[[list[str], float], Any]
EmitFn = Callable[[dict], Awaitable[None] | None]

# Per-step timeouts (seconds) — bounded so a hung command can't wedge the cycle.
PREFLIGHT_TIMEOUT = 15.0
GIT_TIMEOUT = 120.0
UV_TIMEOUT = 600.0
NPM_TIMEOUT = 600.0
PYTEST_TIMEOUT = 180.0

STEP_LABELS = {
    "preflight_dirty_guard": "Check working tree is clean",
    "git_pull": "Update Hannibal source",
    "uv_sync": "Sync dependencies",
    "frontend_build": "Rebuild web UI",
    "refresh_tools": "Refresh tool availability",
    "diagnostics": "Run self-check (tools + runtime)",
    "fast_pytest": "Run fast test subset",
}

# The bounded smoke subset — NOT the full suite. -x fail-fast, no cache, marker-scoped.
PYTEST_CMD = ["uv", "run", "pytest", "-q", "-x", "-p", "no:cacheprovider", "-m", "doctor_smoke"]


def plan_step_ids(skip_pull: bool = False, skip_tests: bool = False) -> list[str]:
    """The ordered step ids a cycle WILL emit, for the SSE `start` frame."""
    ids: list[str] = []
    if not skip_pull:
        ids += ["preflight_dirty_guard", "git_pull", "uv_sync", "frontend_build"]
    ids += ["refresh_tools", "diagnostics"]
    if not skip_tests:
        ids += ["fast_pytest"]
    return ids


def _tail(text: str, n: int = 20) -> list[str]:
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    return lines[-n:]


async def _emit(emit: EmitFn, ev: dict) -> None:
    res = emit(ev)
    if inspect.isawaitable(res):
        await res


async def _run(run_fn: RunFn, cmd: list[str], timeout: float):
    """Offload the (blocking) injected run_fn so the event loop keeps flushing frames."""
    return await asyncio.to_thread(run_fn, cmd, timeout)


def _out(r) -> str:
    return ((getattr(r, "stdout", "") or "") + (getattr(r, "stderr", "") or ""))


async def _diag_dump() -> dict:
    report = await asyncio.to_thread(run_diagnostics, "fast")
    return report.model_dump(mode="json")


async def run_update_cycle(run_fn: RunFn, emit: EmitFn, cfg,
                           skip_pull: bool = False, skip_tests: bool = False) -> dict:
    """Run the ordered maintenance steps. Returns the terminal summary dict."""
    restart_required = False
    overall_fail = False
    report: dict | None = None
    skip_git = skip_pull

    async def emit_step(step_id: str, status: str, detail: str, lines: list[str] | None = None):
        ev = {"type": "step", "id": step_id, "label": STEP_LABELS[step_id],
              "status": status, "detail": detail}
        if lines:
            ev["lines"] = lines
        await _emit(emit, ev)

    async def running(step_id: str):
        await _emit(emit, {"type": "step", "id": step_id, "label": STEP_LABELS[step_id],
                           "status": "running", "detail": ""})

    def finalize(rep: dict) -> dict:
        return {"overall": "fail" if overall_fail else "pass",
                "restart_required": restart_required, "report": rep,
                "summary": rep.get("summary", {})}

    # ── STEP 1: dirty-tree guard (only when a pull is planned) ──────────────────────
    if not skip_pull:
        await running("preflight_dirty_guard")
        try:
            r = await _run(run_fn, ["git", "rev-parse", "--is-inside-work-tree"], PREFLIGHT_TIMEOUT)
        except subprocess.TimeoutExpired:
            await emit_step("preflight_dirty_guard", "fail", "git check timed out after 15s")
            overall_fail = True
            return finalize(await _diag_dump())

        inside = (getattr(r, "returncode", 1) == 0 and
                  (getattr(r, "stdout", "") or "").strip() == "true")
        if not inside:
            # Not a git work tree — skip the whole update path, but the self-check still runs.
            await emit_step("preflight_dirty_guard", "skip", "not a git work tree; update path skipped")
            await emit_step("git_pull", "skip", "not a git work tree")
            await emit_step("uv_sync", "skip", "not a git work tree")
            await emit_step("frontend_build", "skip", "not a git work tree")
            skip_git = True
        else:
            # Guard on MODIFIED TRACKED files only: untracked runtime files (data/,
            # screenshots, logs, scratchpad) live on every real box and never block a
            # fast-forward pull, so counting them would wedge Update permanently.
            r2 = await _run(run_fn, ["git", "status", "--porcelain", "--untracked-files=no"], PREFLIGHT_TIMEOUT)
            dirty = [ln for ln in (getattr(r2, "stdout", "") or "").splitlines() if ln.strip()]
            if dirty:
                # HARD ABORT before any pull. Never stash/reset/discard the operator's work.
                await emit_step(
                    "preflight_dirty_guard", "fail",
                    f"working tree has {len(dirty)} uncommitted change(s) — aborting before "
                    f"any pull. Commit or stash them, then retry.",
                    lines=dirty[:50])
                overall_fail = True
                return finalize(await _diag_dump())
            await emit_step("preflight_dirty_guard", "ok", "working tree clean")

    # ── STEP 2: git pull --ff-only ──────────────────────────────────────────────────
    if not skip_git:
        await running("git_pull")
        # Remember where we were so we can tell whether the pull touched frontend/.
        old_head = ""
        try:
            hr = await _run(run_fn, ["git", "rev-parse", "HEAD"], PREFLIGHT_TIMEOUT)
            old_head = (getattr(hr, "stdout", "") or "").strip()
        except subprocess.TimeoutExpired:
            old_head = ""
        try:
            r = await _run(run_fn, ["git", "pull", "--ff-only"], GIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            await emit_step("git_pull", "fail", "git pull timed out after 120s")
            overall_fail = True
            return finalize(await _diag_dump())
        out = _out(r)
        if getattr(r, "returncode", 1) != 0:
            await emit_step("git_pull", "fail",
                            "git pull --ff-only failed (non-fast-forward or error); not forcing",
                            lines=_tail(out))
            overall_fail = True
            return finalize(await _diag_dump())   # cycle stops on a pull failure
        changed = "up to date" not in (getattr(r, "stdout", "") or "").lower()
        restart_required = restart_required or changed
        await emit_step("git_pull", "ok",
                        "source updated" if changed else "already up to date", lines=_tail(out))

        # ── STEP 3: uv sync ─────────────────────────────────────────────────────────
        await running("uv_sync")
        try:
            r = await _run(run_fn, ["uv", "sync"], UV_TIMEOUT)
        except subprocess.TimeoutExpired:
            await emit_step("uv_sync", "fail", "uv sync timed out after 600s")
            overall_fail = True
            restart_required = True   # deps may be half-applied
        else:
            if getattr(r, "returncode", 1) != 0:
                await emit_step("uv_sync", "fail", "uv sync failed", lines=_tail(_out(r)))
                overall_fail = True
                restart_required = True
            else:
                restart_required = restart_required or changed
                await emit_step("uv_sync", "ok", "dependencies in sync", lines=_tail(_out(r)))

        # ── STEP 3b: rebuild the web UI when the pull touched frontend/ ──────────────
        # A pull updates files on disk, but the browser is served the prebuilt bundle in
        # frontend/dist — stale until rebuilt. Gate on an actual frontend/ change so a
        # backend-only pull never pays the npm cost. Static files are served fresh from
        # disk, so a rebuild needs a browser hard-refresh, NOT a backend restart.
        fe_changed = False
        if changed and old_head:
            rdiff = await _run(run_fn, ["git", "diff", "--name-only", old_head, "HEAD"], PREFLIGHT_TIMEOUT)
            fe_changed = any(ln.strip().startswith("frontend/")
                             for ln in (getattr(rdiff, "stdout", "") or "").splitlines())
        if not fe_changed:
            await emit_step("frontend_build", "skip",
                            "no frontend changes" if changed else "already up to date")
        else:
            await running("frontend_build")
            try:
                r = await _run(run_fn, ["npm", "--prefix", "frontend", "ci"], NPM_TIMEOUT)
                if getattr(r, "returncode", 1) == 0:
                    r = await _run(run_fn, ["npm", "--prefix", "frontend", "run", "build"], NPM_TIMEOUT)
            except subprocess.TimeoutExpired:
                await emit_step("frontend_build", "fail", f"npm timed out after {int(NPM_TIMEOUT)}s")
                overall_fail = True
            except (FileNotFoundError, OSError) as exc:
                # npm absent (backend-only box) shouldn't hard-fail maintenance — warn instead.
                await emit_step("frontend_build", "warn",
                                "npm unavailable — UI not rebuilt; run 'npm --prefix frontend ci "
                                f"&& npm --prefix frontend run build' by hand ({str(exc)[:80]})")
            else:
                if getattr(r, "returncode", 1) != 0:
                    await emit_step("frontend_build", "fail",
                                    "npm ci/build failed — the UI bundle was not updated",
                                    lines=_tail(_out(r)))
                    overall_fail = True
                else:
                    await emit_step("frontend_build", "ok", "web UI rebuilt", lines=_tail(_out(r)))

    # ── STEP 4: in-process tool-registry refresh (cannot fail the cycle) ─────────────
    await running("refresh_tools")
    try:
        from src.tools import registry as tool_registry
        tool_registry.load_all(cfg.tools.definitions_dir)
        errs = tool_registry.get_errors()
        if errs:
            await emit_step("refresh_tools", "warn",
                            f"reloaded; {len(errs)} tool definition error(s)",
                            lines=[f"{k}: {str(v)[:120]}" for k, v in list(errs.items())[:20]])
        else:
            await emit_step("refresh_tools", "ok",
                            f"reloaded {len(tool_registry.list_tools())} tool definitions")
    except Exception as exc:  # pragma: no cover - reload is best-effort
        await emit_step("refresh_tools", "warn", f"reload skipped: {str(exc)[:160]}")

    # ── STEP 5: fast diagnostics (offline, read-only, never raises) ──────────────────
    await running("diagnostics")
    report_obj = await asyncio.to_thread(run_diagnostics, "fast")
    report = report_obj.model_dump(mode="json")
    counts = report.get("summary", {})
    fails, warns = counts.get("fail", 0), counts.get("warn", 0)
    d_status = "fail" if fails else ("warn" if warns else "ok")
    if fails:
        overall_fail = True
    await emit_step("diagnostics", d_status,
                    f"{counts.get('ok', 0)} ok / {warns} warn / {fails} fail "
                    f"/ {counts.get('skip', 0)} skip")

    # ── STEP 6: bounded pytest smoke subset ─────────────────────────────────────────
    if skip_tests:
        await emit_step("fast_pytest", "skip", "skipped by request")
    else:
        await running("fast_pytest")
        try:
            r = await _run(run_fn, PYTEST_CMD, PYTEST_TIMEOUT)
        except subprocess.TimeoutExpired:
            await emit_step("fast_pytest", "fail", "pytest timed out after 180s")
            overall_fail = True
        else:
            rc = getattr(r, "returncode", 1)
            if rc == 0:
                await emit_step("fast_pytest", "ok", "smoke tests passed", lines=_tail(_out(r)))
            elif rc == 5:   # pytest: no tests collected for the marker
                await emit_step("fast_pytest", "warn", "no smoke tests selected", lines=_tail(_out(r)))
            else:
                await emit_step("fast_pytest", "fail", "smoke tests failed", lines=_tail(_out(r)))
                overall_fail = True

    return finalize(report)
