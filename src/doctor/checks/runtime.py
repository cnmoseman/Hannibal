"""Local fast-runtime diagnostic group — offline, read-only, never raises.

Checks the things that must be healthy for the server to serve, without touching the
network or spawning tools:

  * runtime.config     — config.yaml loads and pydantic-validates.
  * runtime.database   — init_db() is idempotent; a SELECT on a known table succeeds.
  * runtime.data_dir   — the DB's parent dir is writable (temp-file touch).
  * runtime.screenshots— the screenshots dir is writable (temp-file touch).
  * runtime.embedder   — the child-process-isolated embedder self-test (WARN, not FAIL:
                         a failure just auto-disables intel RAG; the server still serves).
  * runtime.playwright — a Chromium binary exists on disk (WARN: visual recon degrades).

Every failure becomes a WARN/FAIL row; nothing here propagates an exception.
"""
from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path

from src.doctor.model import CheckResult, Status

log = logging.getLogger(__name__)


def _dir_writable(path: Path) -> bool:
    """True if we can create+delete a temp file in `path` (creating it if missing)."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".doctor_", dir=str(path))
        os.close(fd)
        os.unlink(name)
        return True
    except OSError:
        return False


def _check_config() -> tuple[CheckResult, object | None]:
    """Load + validate config.yaml. Returns the row and the cfg (None on failure)."""
    try:
        from src.config import get_config
        cfg = get_config()
        return (CheckResult(id="runtime.config", group="runtime", label="Configuration",
                            status=Status.ok, detail="config.yaml loaded and validated"), cfg)
    except Exception as exc:  # pragma: no cover - defensive; config normally loads
        return (CheckResult(id="runtime.config", group="runtime", label="Configuration",
                            status=Status.fail, detail=f"config load failed: {str(exc)[:200]}",
                            fix="copy config.yaml.example to config.yaml and fill it in"), None)


def _check_database(cfg) -> CheckResult:
    try:
        from src.database import get_conn, init_db
        db_path = cfg.database.path
        init_db(db_path)  # idempotent
        with get_conn() as conn:
            conn.execute("SELECT COUNT(*) FROM engagements").fetchone()
        return CheckResult(id="runtime.database", group="runtime", label="Database",
                           status=Status.ok, detail=f"opened {db_path}; engagements table readable",
                           meta={"path": db_path})
    except Exception as exc:
        return CheckResult(id="runtime.database", group="runtime", label="Database",
                           status=Status.fail, detail=f"DB open/query failed: {str(exc)[:200]}",
                           fix="check database.path in config.yaml is writable")


def _check_data_writable(cfg) -> CheckResult:
    parent = Path(cfg.database.path).resolve().parent
    if _dir_writable(parent):
        return CheckResult(id="runtime.data_dir", group="runtime", label="Data directory writable",
                           status=Status.ok, detail=f"{parent} is writable", meta={"path": str(parent)})
    return CheckResult(id="runtime.data_dir", group="runtime", label="Data directory writable",
                       status=Status.fail, detail=f"{parent} is not writable",
                       fix="ensure the process user can write the DB directory")


def _check_screenshots() -> CheckResult:
    try:
        from src.osint.screenshots import SHOT_ROOT
        shot_dir = Path(SHOT_ROOT)
    except Exception:
        shot_dir = Path("data/screenshots")
    if _dir_writable(shot_dir):
        return CheckResult(id="runtime.screenshots", group="runtime",
                           label="Screenshots directory writable", status=Status.ok,
                           detail=f"{shot_dir} is writable", meta={"path": str(shot_dir)})
    return CheckResult(id="runtime.screenshots", group="runtime",
                       label="Screenshots directory writable", status=Status.warn,
                       detail=f"{shot_dir} is not writable (visual recon will fail to save)",
                       fix="ensure the process user can write data/screenshots")


def _check_embedder() -> CheckResult:
    """Reuse the child-process-isolated self-test. It NEVER raises and can't crash us."""
    if os.getenv("HANNIBAL_DISABLE_INTEL_RAG") == "1":
        return CheckResult(id="runtime.embedder", group="runtime", label="Intel-RAG embedder",
                           status=Status.skip, detail="disabled via HANNIBAL_DISABLE_INTEL_RAG=1")
    try:
        from src.rag.embedder import is_available, run_embedder_selftest
        if not is_available():
            return CheckResult(id="runtime.embedder", group="runtime", label="Intel-RAG embedder",
                               status=Status.warn,
                               detail="fastembed not installed — intel RAG disabled; chat uses "
                                      "digest + structured context",
                               fix="uv sync  (installs fastembed) if you want retrieval-grounded chat")
        ok = run_embedder_selftest()
        if ok:
            return CheckResult(id="runtime.embedder", group="runtime", label="Intel-RAG embedder",
                               status=Status.ok, detail="child-process self-test passed")
        return CheckResult(id="runtime.embedder", group="runtime", label="Intel-RAG embedder",
                           status=Status.warn,
                           detail="self-test failed — intel RAG auto-disabled on this host "
                                  "(SIGILL/OOM); the server still runs fine")
    except Exception as exc:  # the self-test itself is defensive, but never let this raise
        return CheckResult(id="runtime.embedder", group="runtime", label="Intel-RAG embedder",
                           status=Status.warn, detail=f"embedder check skipped: {str(exc)[:160]}")


def _check_playwright() -> CheckResult:
    try:
        from src.osint.pdf_export import chromium_path
        exe = chromium_path()
    except Exception:
        exe = None
    if exe and os.path.exists(exe):
        return CheckResult(id="runtime.playwright", group="runtime", label="Chromium (visual recon)",
                           status=Status.ok, detail=f"chromium at {exe}", meta={"path": exe})
    return CheckResult(id="runtime.playwright", group="runtime", label="Chromium (visual recon)",
                       status=Status.warn,
                       detail="no Chromium/Chrome binary found — screenshots + PDF export degraded",
                       fix="sudo apt install chromium")


def run_runtime_checks() -> list[CheckResult]:
    """All local fast-runtime rows. Config is checked first; DB/data checks reuse its cfg."""
    results: list[CheckResult] = []
    cfg_row, cfg = _check_config()
    results.append(cfg_row)
    if cfg is not None:
        results.append(_check_database(cfg))
        results.append(_check_data_writable(cfg))
    results.append(_check_screenshots())
    results.append(_check_embedder())
    results.append(_check_playwright())
    return results
