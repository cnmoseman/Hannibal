"""Hannibal Doctor — self-check + maintenance diagnostics.

Public API:
    run_diagnostics(profile='fast', only=None, which_fn=shutil.which, run_fn=None) -> DoctorReport

IO is injected so the whole thing is hermetically testable: `which_fn` resolves binaries
(defaults to shutil.which) and `run_fn` — reserved for future network/subprocess profiles —
is never called when None, so `run_diagnostics()` performs NO subprocess or network work in
the default 'fast' profile. The fast profile is offline, read-only, and never raises: any
failure becomes a WARN/FAIL row rather than an exception.

The update/self-heal cycle (git pull + uv sync + tests) lives in `src.doctor.update`.
"""
from __future__ import annotations

import logging
import shutil
from datetime import datetime, timezone
from typing import Callable

from src.doctor.checks.runtime import run_runtime_checks
from src.doctor.checks.tools import run_tools_checks
from src.doctor.model import CheckResult, DoctorReport, Status, summarize

log = logging.getLogger(__name__)

WhichFn = Callable[[str], str | None]

__all__ = [
    "run_diagnostics", "hannibal_version", "ensure_tools_loaded",
    "DoctorReport", "CheckResult", "Status", "summarize",
]


def hannibal_version() -> str:
    """Best-effort package version (from installed metadata, else pyproject fallback)."""
    try:
        from importlib.metadata import version
        return version("hannibal")
    except Exception:
        return "0.0.0"


def ensure_tools_loaded() -> None:
    """Load the tool registry once if it is empty.

    In the running server the lifespan already loaded it; a standalone caller (CLI /
    a fresh test process) hasn't. This is idempotent — it only loads when the registry
    is empty AND has no recorded errors, so it never disturbs an already-loaded registry
    or re-loads on top of the hot-watcher. Never raises: a config/load failure just
    leaves the registry empty and the tools group reports accordingly.
    """
    try:
        from src.tools import registry as tool_registry
        if tool_registry.list_tools() or tool_registry.get_errors():
            return
        from src.config import get_config
        tools_dir = get_config().tools.definitions_dir
        tool_registry.load_all(tools_dir)
    except Exception:  # pragma: no cover - defensive; diagnostics must not crash on load
        log.warning("doctor: tool registry ensure-load failed", exc_info=True)


def run_diagnostics(profile: str = "fast", only: list[str] | None = None,
                    which_fn: WhichFn = shutil.which, run_fn=None) -> DoctorReport:
    """Run the diagnostic groups and return a `DoctorReport`.

    profile: only 'fast' is defined today (tools presence + local runtime). Unknown
             profiles fall back to fast.
    only:    optional list of group names to include (e.g. ['tools']); None = all.
    which_fn: binary resolver (injected for tests).
    run_fn:  reserved for future subprocess/network checks; unused in 'fast' and never
             invoked when None, guaranteeing an offline run.
    """
    ensure_tools_loaded()

    groups = {"tools", "runtime"}
    if only:
        wanted = {g.lower() for g in only}
        groups &= wanted

    results: list[CheckResult] = []
    if "tools" in groups:
        try:
            results.extend(run_tools_checks(which_fn=which_fn))
        except Exception as exc:  # a group runner should not, but must never sink the report
            results.append(CheckResult(id="tools.error", group="tools", label="tools group",
                                       status=Status.fail, detail=f"tool checks crashed: {str(exc)[:200]}"))
    if "runtime" in groups:
        try:
            results.extend(run_runtime_checks())
        except Exception as exc:  # pragma: no cover - run_runtime_checks is itself defensive
            results.append(CheckResult(id="runtime.error", group="runtime", label="runtime group",
                                       status=Status.fail, detail=f"runtime checks crashed: {str(exc)[:200]}"))

    return DoctorReport.build(
        hannibal_version=hannibal_version(),
        generated_at=datetime.now(timezone.utc).isoformat(),
        profile="fast",
        results=results,
    )
