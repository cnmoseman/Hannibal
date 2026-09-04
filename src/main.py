"""FastAPI application entry point.

Serves the API and (after `make build-frontend`) the built React static assets.
Run: uv run hannibal
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv

# Populate env (HANNIBAL_SECRET, OSINT *_API_KEY fallbacks) from .env before any
# module reads os.environ. The app never loaded .env before this.
load_dotenv()

from fastapi import FastAPI, HTTPException, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from src.config import load_config, get_config
from src.database import init_db
from src.safeguards import audit_trail
from src.tools import registry as tool_registry
from src.skills import registry as skill_registry
from src.api.routes import (
    engagement,
    audit,
    commands,
    tools as tools_route,
    osint as osint_route,
    platform as platform_route,
    memory as memory_route,
    skills as skills_route,
    settings as settings_route,
    auto as auto_route,
    parser as parser_route,
    autopilot_report as autopilot_report_route,
    phishing as phishing_route,
    intel as intel_route,
    active_funnel as active_funnel_route,
    attribution as attribution_route,
    surus as surus_route,
    findings as findings_route,
    doctor as doctor_route,
    team_server as team_server_route,
    templates as templates_route,
    schedule as schedule_route,
)
from src.api.websocket import chat_websocket, autopilot_websocket

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
# httpx logs every request URL at INFO, which leaks API keys passed as query params
# (e.g. SerpAPI's ?api_key=). Quiet it to WARNING so secrets don't land in the logs.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    cfg = load_config()
    log.info("Hannibal starting — authorized engagements only")

    # Read-or-generate the local-API token (data/api_token, 0600) before serving so
    # the very first request can be authenticated. Env HANNIBAL_API_TOKEN wins.
    from src.api.auth import ensure_api_token
    ensure_api_token()

    # Initialize database
    init_db(cfg.database.path)
    log.info("Database ready: %s", cfg.database.path)

    # First-run bootstrap: a fresh install (empty DB — the DB is gitignored, so every clone
    # starts blank) gets ONE populated, entirely-fictional demo engagement (Cannae) so the app
    # isn't a blank slate and the guided tour has real data to ride on. No-ops once any
    # engagement exists, so it never disturbs a real operator's data. Best-effort — a seed
    # failure must never stop the server from starting.
    import sys
    if "pytest" not in sys.modules:   # never inject demo data into a test run
        try:
            from scripts.seed_demo_engagements import ensure_first_run_demo
            if ensure_first_run_demo():
                log.info("First run — seeded the Cannae demo engagement (fictional sample data).")
        except Exception:
            log.warning("first-run demo seed skipped", exc_info=True)

    # Configure audit trail
    audit_trail.configure(cfg.audit.log_file)
    log.info("Audit log: %s", cfg.audit.log_file)

    # Load tool registry and start hot-loader
    tool_registry.load_all(cfg.tools.definitions_dir)
    tool_registry.start_watcher(cfg.tools.definitions_dir)
    summary = tool_registry.get_registry_summary()
    log.info("Tool registry: %d tools loaded, %d errors", len(summary["loaded"]), len(summary["errors"]))
    if summary["errors"]:
        for fname, err in summary["errors"].items():
            log.error("Bad tool definition '%s': %s", fname, err)

    # Load skills index (hot-reloads when scripts/import_skills.py rewrites it)
    skill_registry.load_index("./skills/index.json")
    skill_registry.start_watcher()
    s_summary = skill_registry.summary()
    log.info("Skills index: %d skills, %d tools (v%s)",
             s_summary.get("loaded_skills", 0),
             s_summary.get("loaded_tools", 0),
             s_summary.get("version"))

    from src.platform import get_platform
    p = get_platform()  # raises RuntimeError if not Linux
    log.info("Platform: %s — tools run natively", p)

    # Seed sample engagement if DB is empty
    _seed_if_empty()

    # Warm the egress-IP cache in the background so the first command's audit row
    # already carries the source IP (no first-hit lookup latency). Best-effort;
    # never blocks startup and silently no-ops if offline.
    import asyncio
    from src.execution import get_execution_provider
    asyncio.create_task(asyncio.to_thread(get_execution_provider().public_egress_ip))

    # One-time isolated embedder self-test. fastembed/onnxruntime can die by signal — SIGILL
    # on a CPU/VM without AVX, or an OOM-kill — which would otherwise take the whole server
    # down mid-chat (the crash happens in a native lib, uncatchable by try/except). Prove it
    # in a child process first; if the probe crashes, disable intel RAG here and serve on.
    import os
    if os.getenv("HANNIBAL_DISABLE_INTEL_RAG") != "1":
        try:
            from src.rag.embedder import is_available, run_embedder_selftest
            from src.rag.store import set_embedder_health
            if is_available():
                ok = await asyncio.to_thread(run_embedder_selftest)
                set_embedder_health(ok)
                log.info("Intel RAG embedder self-test: %s",
                         "passed" if ok else "FAILED — intel RAG disabled on this host")
        except Exception:
            log.warning("embedder self-test skipped (error)", exc_info=True)

    # Continuous-monitoring rescan scheduler (W6). DEFAULT-DISABLED per engagement and HARD-OFF
    # via HANNIBAL_DISABLE_SCHEDULER — an unattended timer that runs loud scans is the biggest
    # hazard in this wave, so it starts only when neither guard is set. Never blocks startup.
    _scheduler_task = None
    if os.getenv("HANNIBAL_DISABLE_SCHEDULER") == "1":
        log.info("Rescan scheduler disabled (HANNIBAL_DISABLE_SCHEDULER=1)")
    elif "pytest" not in sys.modules:      # never spin the loop inside a test run
        from src.scheduler import scheduler_loop
        _scheduler_task = asyncio.create_task(scheduler_loop())

    # Team Server auto-sync (bidirectional): when the CP connection is enabled + auto_sync is on,
    # a background loop pushes this instance's findings up and pulls teammates' findings down on a
    # timer, so the team view stays current with no manual button. HARD-OFF via
    # HANNIBAL_DISABLE_TEAM_SYNC. No LLM calls, so no token cost. Never blocks startup.
    _team_sync_task = None
    if os.getenv("HANNIBAL_DISABLE_TEAM_SYNC") == "1":
        log.info("Team auto-sync disabled (HANNIBAL_DISABLE_TEAM_SYNC=1)")
    elif "pytest" not in sys.modules:      # never spin the loop inside a test run
        from src.team_server.autosync import team_autosync_loop
        _team_sync_task = asyncio.create_task(team_autosync_loop())

    log.info("Server ready on http://%s:%d", cfg.server.host, cfg.server.port)
    yield

    for _task in (_scheduler_task, _team_sync_task):
        if _task is not None:
            _task.cancel()
            try:
                await _task
            except (asyncio.CancelledError, Exception):
                pass
    tool_registry.stop_watcher()
    skill_registry.stop_watcher()
    log.info("Hannibal shut down")


def _seed_if_empty() -> None:
    """Insert the sample engagement if no engagements exist yet."""
    from src.database import get_conn
    import json
    from datetime import datetime, timezone

    with get_conn() as conn:
        count = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
        if count > 0:
            return

        eid = "sample-engagement-001"
        ts = datetime.now(timezone.utc).isoformat()
        scope = {
            "cidrs": [],
            "ips": [],
            "domains": ["scanme.nmap.org"],
            "time_window": None,
            "current_phase": "recon",
        }
        conn.execute(
            """INSERT INTO engagements (id, name, description, scope_json, status, created_at, updated_at)
               VALUES (?, ?, ?, ?, 'active', ?, ?)""",
            (
                eid,
                "Sample",
                "Sample engagement against scanme.nmap.org — the host Nmap provides for authorized scan testing.",
                json.dumps(scope),
                ts, ts,
            ),
        )
        log.info("Seeded sample engagement: %s", eid)


_access_log_redaction_installed = False


def _install_access_log_redaction() -> None:
    """Add a filter to uvicorn's access logger that redacts the bootstrap token from
    the request line (GET /api/auth/bootstrap?k=<token>). The token is a long-lived
    credential and the access log reaches a far wider audience (stdout/journald, shipped
    logs, CI, a screen-share) than the 0600 data/api_token file. Idempotent, and
    defensive: if a log record is not the expected string-tuple it no-ops."""
    global _access_log_redaction_installed
    if _access_log_redaction_installed:
        return
    import re

    class _RedactBootstrapToken(logging.Filter):
        _pat = re.compile(r"([?&]k=)[^&\s\"']+")

        def filter(self, record: logging.LogRecord) -> bool:
            try:
                if record.args:
                    record.args = tuple(
                        self._pat.sub(r"\1[REDACTED]", a) if isinstance(a, str) else a
                        for a in record.args
                    )
            except Exception:
                pass
            return True

    logging.getLogger("uvicorn.access").addFilter(_RedactBootstrapToken())
    _access_log_redaction_installed = True


def create_app() -> FastAPI:
    app = FastAPI(
        title="Hannibal",
        description="AI-powered assistant for authorized penetration-testing engagements",
        version="0.1.0",
        lifespan=lifespan,
    )

    # The bundled frontend talks to /api on its own origin (relative URLs), so no
    # cross-origin grant is needed for normal use. Restrict CORS to loopback origins
    # on the configured port (plus any explicit config allowlist) instead of the old
    # wildcard-with-credentials, which reflected EVERY origin and let any web page the
    # operator visited drive this unauthenticated API cross-origin. See audit H1.
    _cfg = get_config()
    _allowed_origins = _cfg.server.cors_origins or [
        f"http://localhost:{_cfg.server.port}",
        f"http://127.0.0.1:{_cfg.server.port}",
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Local-API auth (audit Critical #1). Registered right after CORS so it is the
    # OUTERMOST middleware and runs first: a Host/token failure is rejected before
    # any route runs. cfg is read per-request (get_config) so the env/config
    # kill-switch is honored live.
    from src.api.auth import register_auth_middleware, router as auth_router
    register_auth_middleware(app, get_config)

    # Keep the bootstrap token out of uvicorn's access log. Installed HERE (create_app)
    # rather than only in run() so it also applies when the app is launched directly
    # (`uvicorn src.main:app`, gunicorn, a systemd ExecStart) and not just via `hannibal`.
    _install_access_log_redaction()

    # API routers
    app.include_router(engagement.router)
    app.include_router(audit.router)
    app.include_router(commands.router)
    app.include_router(tools_route.router)
    app.include_router(osint_route.router)
    app.include_router(platform_route.router)
    app.include_router(memory_route.router)
    app.include_router(skills_route.router)
    app.include_router(settings_route.router)
    app.include_router(templates_route.router)
    app.include_router(auto_route.router)
    app.include_router(parser_route.router)
    app.include_router(autopilot_report_route.router)
    app.include_router(phishing_route.router)
    app.include_router(intel_route.router)
    app.include_router(active_funnel_route.router)
    app.include_router(attribution_route.router)
    app.include_router(surus_route.router)
    app.include_router(findings_route.router)
    app.include_router(doctor_route.router)
    app.include_router(team_server_route.router)
    app.include_router(schedule_route.router)
    app.include_router(auth_router)

    from src.api.auth import require_ws

    # WebSocket chat endpoint.
    # NOTE: the HTTP auth middleware does NOT cover WebSocket scope — any new WS
    # endpoint MUST call require_ws() and close(1008) before accepting, like this.
    @app.websocket("/ws/chat")
    async def ws_chat(websocket: WebSocket):
        if not require_ws(websocket):
            await websocket.close(code=1008)  # policy violation; do NOT accept()
            return
        await chat_websocket(websocket)

    # WebSocket: L3 autopilot run driving/streaming.
    # NOTE: the HTTP auth middleware does NOT cover WebSocket scope — any new WS
    # endpoint MUST call require_ws() and close(1008) before accepting, like this.
    @app.websocket("/ws/autopilot")
    async def ws_autopilot(websocket: WebSocket):
        if not require_ws(websocket):
            await websocket.close(code=1008)  # policy violation; do NOT accept()
            return
        await autopilot_websocket(websocket)

    # Serve built React frontend if available
    cfg = get_config()

    # Restore a GUI-saved LLM API key (encrypted at rest) into the environment so
    # the operator doesn't re-enter it every restart. Real env / .env still wins,
    # and it's scoped to the configured provider's env var.
    from src.safeguards import llm_secret
    llm_secret.apply_persisted_llm_key(cfg.llm.api_key_env)

    static_dir = Path(cfg.server.static_dir)
    assets_dir = static_dir / "assets"
    if static_dir.exists() and assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str):
            # An unmatched /api/* GET must 404 as JSON, not fall through to index.html —
            # otherwise the frontend's fetch(...).json() chokes on HTML and hides the real
            # cause (a mistyped/removed endpoint).
            if full_path == "api" or full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not found")
            index = static_dir / "index.html"
            if index.exists():
                return FileResponse(str(index))
            return {"message": "Frontend not built. Run: make build-frontend"}
    else:
        @app.get("/", include_in_schema=False)
        async def root():
            return {
                "message": "Hannibal API is running. Frontend not built.",
                "docs": "/docs",
                "setup": "Run: make dev (builds frontend + starts server)",
            }

    return app


app = create_app()


def run() -> None:
    """Console entry point (`hannibal` / `uv run hannibal`): start the server
    using host/port from config.yaml."""
    import uvicorn
    cfg = get_config()
    # Access-log token redaction is installed in create_app() so it applies to every
    # launch path (including `uvicorn src.main:app`), not only this entrypoint.
    uvicorn.run("src.main:app", host=cfg.server.host, port=cfg.server.port, reload=False)


if __name__ == "__main__":
    run()
