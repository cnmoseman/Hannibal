"""FastAPI application entry point.

Serves the API and (after `make build-frontend`) the built React static assets.
Run: uv run hannibal
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath
from typing import Optional

from dotenv import load_dotenv

# Populate env (HANNIBAL_SECRET, OSINT *_API_KEY fallbacks) from .env before any
# module reads os.environ. The app never loaded .env before this.
load_dotenv()

from fastapi import FastAPI, HTTPException, Request, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from src.config import load_config, get_config
from src.database import DatabaseLocked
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
    asn as asn_route,
    attribution as attribution_route,
    surus as surus_route,
    findings as findings_route,
    doctor as doctor_route,
    team_server as team_server_route,
    templates as templates_route,
    schedule as schedule_route,
    recon as recon_route,
)
# recon_report defines no router of its own: it decorates its /report route onto recon_route.router
# at import time (one shared /api/recon router — the unique-prefix rule). Importing it here is what
# registers that route, so recon_route.router carries it when included below.
from src.api.routes import recon_report as _recon_report  # noqa: F401  (route-registration side effect)
from src.api.websocket import chat_websocket, autopilot_websocket, recon_websocket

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

    # ── At-rest DB encryption boot latch ──────────────────────────────────────────────────────
    # Everything DB-touching (init_db + the one-time plaintext->encrypted migration, the first-run
    # seeds, and the DB-reading loops) runs through bootstrap.boot_database, gated on the DB being
    # reachable. A plaintext install (no salt) is always reachable and boots exactly as before. With
    # a passphrase in effect (HANNIBAL_SECRET, or a later unlock) encryption is armed by default and
    # the store migrates in place; an encrypted install with no passphrase boots LOCKED and data
    # routes return 503 {"code":"vault_locked"} until the operator unlocks. allow_headless is off
    # under pytest so the suite never auto-creates a vault or arms encryption (init_db still runs).
    import sys
    from src import bootstrap
    await bootstrap.boot_database(app, allow_headless="pytest" not in sys.modules)

    log.info("Server ready on http://%s:%d", cfg.server.host, cfg.server.port)
    yield

    for _task in (getattr(app.state, "scheduler_task", None),
                  getattr(app.state, "team_sync_task", None)):
        if _task is not None:
            _task.cancel()
            try:
                await _task
            except (asyncio.CancelledError, Exception):
                pass
    tool_registry.stop_watcher()
    skill_registry.stop_watcher()
    log.info("Hannibal shut down")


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


# Static file types served from the SPA build root (the files Vite copies out of public/, beside
# index.html, NOT under /assets). The catch-all that serves them is tokenless, so this is an
# allowlist: anything else (a stray .env/.map/.py or a backup dropped beside index.html) falls
# through to index.html rather than leaking. Excludes .json (config-shaped); PWA manifests use
# .webmanifest.
_ROOT_FILE_SUFFIXES = frozenset({
    ".svg", ".png", ".ico", ".jpg", ".jpeg", ".gif", ".webp", ".avif",
    ".webmanifest", ".txt", ".xml", ".woff", ".woff2", ".ttf",
})


def _safe_dist_file(static_root: Path, full_path: str) -> Optional[Path]:
    """Map a catch-all request path to a real file inside `static_root`, or None if it isn't a
    servable dist-root static asset. The allowlisted-suffix check is FIRST and string-only (no
    syscall), so a normal SPA deep-link like /engagements/123 returns None without touching the
    filesystem. Only on a match do we resolve and require the path to stay inside static_root
    (blocks ../ and absolute-path escapes) and be a regular file. `static_root` must already be
    resolved, so containment is independent of the process cwd. Never raises."""
    if not full_path or PurePosixPath(full_path).suffix.lower() not in _ROOT_FILE_SUFFIXES:
        return None
    try:
        candidate = (static_root / full_path).resolve()
    except (ValueError, OSError):          # e.g. an embedded NUL byte in the path
        return None
    if static_root in candidate.parents and candidate.is_file():
        return candidate
    return None


def create_app() -> FastAPI:
    app = FastAPI(
        title="Hannibal",
        description="AI-powered assistant for authorized penetration-testing engagements",
        version="0.1.0",
        lifespan=lifespan,
    )

    # Fail closed when the DB is an encrypted SQLCipher store and the vault is locked: every
    # get_conn/init_db raises DatabaseLocked (Commit 1), and this one handler turns all of them
    # into a 503 {"code":"vault_locked"} so the ~55 modules and 200+ call sites need no per-site
    # guard. The frontend's vault gate keys on this code to prompt for the passphrase.
    @app.exception_handler(DatabaseLocked)
    async def _vault_locked_handler(request: Request, exc: DatabaseLocked) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": "locked", "code": "vault_locked"})

    # Same fail-closed posture for at-rest ARTIFACT encryption: reading/writing an encrypted
    # artifact (engagement markdown, screenshots, audit) while the vault is locked raises
    # secrets.SecretsError. Map any that reaches the response layer to the same 503 {vault_locked}
    # so a locked vault degrades gracefully instead of 500-ing (the DB path already 503s first in
    # the normal encrypted-DB config; this covers non-DB-gated reads like the screenshot route).
    from src.safeguards.secrets import SecretsError

    @app.exception_handler(SecretsError)
    async def _secrets_locked_handler(request: Request, exc: SecretsError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": "locked", "code": "vault_locked"})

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
    app.include_router(asn_route.router)
    app.include_router(attribution_route.router)
    app.include_router(surus_route.router)
    app.include_router(findings_route.router)
    app.include_router(doctor_route.router)
    app.include_router(team_server_route.router)
    app.include_router(schedule_route.router)
    app.include_router(recon_route.router)   # carries the recon_report /report route too (shared router)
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

    # WebSocket: recon engine run driving/streaming.
    # NOTE: the HTTP auth middleware does NOT cover WebSocket scope — any new WS
    # endpoint MUST call require_ws() and close(1008) before accepting, like this.
    @app.websocket("/ws/recon")
    async def ws_recon(websocket: WebSocket):
        if not require_ws(websocket):
            await websocket.close(code=1008)  # policy violation; do NOT accept()
            return
        await recon_websocket(websocket)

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

        # Resolved once (loop-invariant) so the hot SPA-routing path doesn't re-stat it, and so
        # _safe_dist_file's containment check is independent of any later cwd change.
        static_root = static_dir.resolve()

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str):
            # An unmatched /api/* GET must 404 as JSON, not fall through to index.html —
            # otherwise the frontend's fetch(...).json() chokes on HTML and hides the real
            # cause (a mistyped/removed endpoint).
            if full_path == "api" or full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not found")
            # Serve real static files that live at the dist root or a public/ subfolder
            # (favicon.svg, favicon-32.png, apple-touch-icon.png, robots.txt, …). Vite emits
            # these outside /assets, so without this they'd fall through to index.html and the
            # browser would get HTML where it expects an icon. _safe_dist_file allowlists the
            # extension and confines the path to static_root.
            asset = _safe_dist_file(static_root, full_path)
            if asset is not None:
                # Tokenless origin: serve these read-only assets with a CSP that forbids script,
                # so a scripted .svg/.xml that ever lands in the build can't execute on our origin
                # if navigated to directly (icon/img use is unaffected — subresources don't run
                # SVG scripts regardless).
                return FileResponse(str(asset), headers={
                    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                })
            index = static_dir / "index.html"
            if index.exists():
                # no-cache: the browser revalidates the page on every load, so a rebuilt
                # frontend (new hashed /assets bundle) shows up without a hard reload.
                return FileResponse(str(index), headers={"Cache-Control": "no-cache"})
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
