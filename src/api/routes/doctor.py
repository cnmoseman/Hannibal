"""Hannibal Doctor API — self-check + guarded maintenance/self-heal.

Three endpoints:

  GET  /api/doctor            fast, offline, read-only diagnostics (tools + runtime).
                              Safe to call on page load / section mount.
  GET  /api/doctor/preflight  read-only git guard the UI calls before enabling the
                              destructive Update button (branch/HEAD/dirty status).
  POST /api/doctor/run        SSE stream of the ordered update cycle (dirty guard →
                              git pull --ff-only → uv sync → tool refresh → diagnostics
                              → bounded pytest subset → done). Mirrors the SSE shape used
                              by active_funnel.py: an inner `event_stream()` async generator
                              yielding `data: {json}\\n\\n` frames, returned as a
                              StreamingResponse with `_SSE_HEADERS`.

Subprocess safety lives in the module-local `_run`: each command runs in its own process
group (start_new_session) with stdin=/dev/null and a hard timeout; on timeout the whole
group is SIGKILLed and TimeoutExpired re-raised for the step machine to report. Blocking
work is offloaded to a thread (inside run_update_cycle) so the event loop keeps flushing.
The route NEVER restarts, execs, or kills the server — a successful update ends with
restart_required=true and the UI shows a manual-restart banner.
"""
from __future__ import annotations

import asyncio
import json
import logging
import subprocess
from types import SimpleNamespace

from fastapi import APIRouter, Body
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel

from src.config import get_config
from src.doctor import run_diagnostics
from src.doctor.update import plan_step_ids, run_update_cycle

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/doctor", tags=["doctor"])

# Same SSE headers active_funnel.py / osint.py use — disable proxy buffering so frames flush.
_SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}

_MAX_CAPTURE = 20000   # truncate captured output so a chatty command can't balloon memory


def _sse(d: dict) -> str:
    return f"data: {json.dumps(d)}\n\n"


def _run(cmd: list[str], timeout: float) -> SimpleNamespace:
    """Run a subprocess in its own process group with a hard timeout and no stdin.

    Returns a namespace(returncode, stdout, stderr) with truncated output. Re-raises
    subprocess.TimeoutExpired after SIGKILLing the whole process group so a child that
    forks can't outlive the kill. Never echoes environment; captures stdout/stderr only.
    """
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        import os
        import signal
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:  # pragma: no cover - process already gone
            pass
        try:
            proc.communicate(timeout=5)   # reap
        except Exception:  # pragma: no cover
            pass
        raise
    return SimpleNamespace(returncode=proc.returncode,
                           stdout=(out or "")[:_MAX_CAPTURE], stderr=(err or "")[:_MAX_CAPTURE])


class RunRequest(BaseModel):
    skip_pull: bool = False
    skip_tests: bool = False


@router.get("")
async def doctor_report():
    """Fast, offline, read-only self-check. Never raises — failures become WARN/FAIL rows."""
    report = await run_in_threadpool(run_diagnostics, "fast")
    return report.model_dump(mode="json")


@router.get("/preflight")
async def doctor_preflight():
    """Read-only git guard: branch/HEAD, dirty status, and whether an update is possible.

    Runs git rev-parse / status via the bounded _run; never mutates the tree. If this is
    not a git work tree, can_update is False with a reason (the self-check still works)."""
    def _probe() -> dict:
        try:
            r = _run(["git", "rev-parse", "--is-inside-work-tree"], 15.0)
            is_git = (r.returncode == 0 and (r.stdout or "").strip() == "true")
        except Exception as exc:  # git missing / not a repo
            return {"is_git": False, "branch": "", "head": "", "dirty": False,
                    "dirty_files": [], "can_update": False, "reason": f"git unavailable: {str(exc)[:120]}"}
        if not is_git:
            return {"is_git": False, "branch": "", "head": "", "dirty": False,
                    "dirty_files": [], "can_update": False, "reason": "not a git work tree"}
        try:
            branch = (_run(["git", "rev-parse", "--abbrev-ref", "HEAD"], 15.0).stdout or "").strip()
            head = (_run(["git", "rev-parse", "--short", "HEAD"], 15.0).stdout or "").strip()
            # Only MODIFIED TRACKED files block a fast-forward pull; untracked runtime
            # files (data/, screenshots, logs, scratchpad) are always present on a live
            # box and don't stop `git pull --ff-only`, so exclude them from the guard.
            st = _run(["git", "status", "--porcelain", "--untracked-files=no"], 15.0)
            dirty_files = [ln for ln in (st.stdout or "").splitlines() if ln.strip()]
        except Exception as exc:
            return {"is_git": True, "branch": "", "head": "", "dirty": False,
                    "dirty_files": [], "can_update": False, "reason": f"git query failed: {str(exc)[:120]}"}
        dirty = bool(dirty_files)
        out = {"is_git": True, "branch": branch, "head": head, "dirty": dirty,
               "dirty_files": dirty_files[:200], "can_update": not dirty}
        if dirty:
            out["reason"] = f"working tree has {len(dirty_files)} uncommitted change(s)"
        return out

    return await run_in_threadpool(_probe)


@router.post("/run")
async def doctor_run(body: RunRequest | None = Body(default=None)):
    """Stream the guarded update/self-heal cycle as Server-Sent Events.

    Frames: a `start` frame with the planned step ids; a `step` frame (running→ok/warn/
    fail/skip) per step; an `error` frame on an unexpected failure; a terminal `done`
    frame carrying overall / restart_required / report / summary. The stream is bounded
    and always terminates with a `done`, so the client never hangs."""
    req = body or RunRequest()
    cfg = get_config()
    steps = plan_step_ids(skip_pull=req.skip_pull, skip_tests=req.skip_tests)

    async def event_stream():
        yield _sse({"type": "start", "steps": steps})
        q: asyncio.Queue = asyncio.Queue()
        sentinel = object()
        box: dict = {}

        async def emit(ev: dict):
            await q.put(ev)

        async def drive():
            try:
                box["result"] = await run_update_cycle(
                    run_fn=_run, emit=emit, cfg=cfg,
                    skip_pull=req.skip_pull, skip_tests=req.skip_tests)
            except Exception as exc:                       # never leave the stream hanging
                log.warning("doctor update cycle failed", exc_info=True)
                box["error"] = str(exc)[:200]
            finally:
                await q.put(sentinel)

        task = asyncio.create_task(drive())
        try:
            while True:
                ev = await q.get()
                if ev is sentinel:
                    break
                yield _sse(ev)
            if "error" in box:
                yield _sse({"type": "error", "error": box["error"]})
                yield _sse({"type": "done", "overall": "fail", "restart_required": False,
                            "report": None, "summary": {}})
            else:
                yield _sse({"type": "done", **(box.get("result") or {})})
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS)
