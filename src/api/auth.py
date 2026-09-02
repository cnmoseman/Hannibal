"""Local-API authentication (audit Critical #1, second half).

Hannibal's local API was unauthenticated: any process on the machine (or any web
page via DNS-rebinding) could drive it. This adds two defense layers in one HTTP
middleware plus one WebSocket helper:

  L1  Host allowlist (anti-DNS-rebinding). Every request — even the tokenless SPA
      shell and asset routes — must carry a loopback Host header, so a page whose
      hostname rebinds to a public name is rejected. Note this does NOT make the
      tokenless routes un-reachable cross-origin: a page can embed http://127.0.0.1
      directly (Host: 127.0.0.1 passes). Those routes are safe because they carry no
      secrets and the sensitive routes still require L2 + SameSite — the Host check
      specifically defeats rebinding, it is not a blanket cross-origin gate.
  L2  Token check (anti-local-process). Protected paths must present a valid
      `hb_auth` cookie whose value is the persisted plaintext API token.

The token is stored PLAINTEXT at data/api_token (mode 0600, data/ is gitignored).
It is deliberately NOT put in the Fernet vault: the vault is locked at boot and the
unlock endpoint is itself an /api route, so an encrypted token would brick a cold
boot. Loopback + file perms are the trust boundary here, not encryption-at-rest.
"""
from __future__ import annotations

import hmac
import logging
import os
import secrets
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, RedirectResponse

from src.database import anchor_path

log = logging.getLogger(__name__)

COOKIE_NAME = "hb_auth"
# Anchor to the REPO ROOT, not the process CWD, so a launch from a different directory
# (systemd WorkingDirectory, a different launcher) resolves the SAME token file that
# run.sh minted and printed — a CWD-relative path would generate a divergent token and
# 401 the operator's bootstrap link. Mirrors src/database.py's anchor_path() rationale.
TOKEN_FILE = Path(anchor_path("data/api_token"))
_MAX_AGE = 31536000  # one year

# The live token, read-or-generated once at startup and held for constant-time
# compares. An env override (HANNIBAL_API_TOKEN) always wins over the file.
_api_token: str | None = None
# Latch so the fail-closed "no token configured" error logs once, not per request.
_warned_no_token: bool = False

# Paths under /api that are reachable WITHOUT a token (the bootstrap grant + the
# status probe). Everything else under /api/ needs the cookie.
_TOKENLESS_API = {"/api/auth/bootstrap", "/api/auth/status"}
# Non-/api paths that we still protect (interactive docs expose every route).
_PROTECTED_EXTRA = {"/docs", "/openapi.json", "/redoc"}


def ensure_api_token() -> str:
    """Read the persisted token, or generate + persist one (0600). Env wins.

    Called early in the app lifespan. The env override lets CI / an operator pin a
    known token without touching the file.
    """
    global _api_token
    # Treat an empty / whitespace-only env value as UNSET (fall through to the file).
    # An accidental `HANNIBAL_API_TOKEN=` (systemd/.env) would otherwise be taken as a
    # real override, fail-close the whole API, and 401 the file-token bootstrap URL
    # run.sh prints — a server-up-but-nobody-can-log-in foot-gun.
    env = os.environ.get("HANNIBAL_API_TOKEN")
    if env and env.strip():
        _api_token = env.strip()
        return _api_token
    if TOKEN_FILE.exists():
        existing = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if existing:
            _api_token = existing
            return _api_token
        # Empty / truncated file (crash mid-write, disk-full, an operator `touch`).
        # Do NOT cache the empty value — that would fail-close login forever with no
        # self-heal; fall through and regenerate over it.
    # Generate + persist. data/ is gitignored; create it if missing and write the file
    # with owner-only perms so no other local user can read the token. O_EXCL guards a
    # concurrent first-run (run.sh mints in one process, the server lifespan in another):
    # the loser re-reads the winner's token instead of O_TRUNC-clobbering it, so the
    # printed bootstrap link always matches the running server's token.
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(str(TOKEN_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        existing = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if existing:
            _api_token = existing
            return _api_token
        # Raced against a process that created-but-not-yet-wrote, or an empty file: take
        # it over with a plain (truncating) write so we still end up with a valid token.
        fd = os.open(str(TOKEN_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(str(TOKEN_FILE), 0o600)  # belt-and-suspenders vs. a permissive umask
    _api_token = token
    return _api_token


def get_api_token() -> str | None:
    """The live token (env override wins even if ensure_api_token cached the file).

    An empty / whitespace-only env value is treated as UNSET (see ensure_api_token)."""
    env = os.environ.get("HANNIBAL_API_TOKEN")
    if env and env.strip():
        return env.strip()
    return _api_token


def token_matches(candidate: str | None) -> bool:
    """Constant-time compare of a presented token against the live one.

    FAIL CLOSED: if the stored token is empty/None, deny everything and log at
    ERROR — a misconfigured server must never authenticate anyone.
    """
    global _warned_no_token
    stored = get_api_token()
    if not stored:
        # Log ONCE, not per-request: while fail-closed every incoming request (incl. the
        # SPA polling /api/auth/status) would otherwise emit an ERROR line and flood the
        # journal. Reset the latch once a token reappears so a later loss logs again.
        if not _warned_no_token:
            log.error("API auth fail-closed: no API token is configured; denying all requests")
            _warned_no_token = True
        return False
    _warned_no_token = False
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), stored.encode("utf-8"))


# The config kill-switch, resolved ONCE when the middleware is registered. auth_enabled
# is a static deploy setting, so we must not re-read it per request: get_config() calls
# load_config() which re-opens and re-parses config.yaml every time (no cache), and the
# middleware runs on EVERY request incl. static assets — reading it per request would do
# blocking file I/O + YAML parse on the event loop. The env kill-switch stays live.
_cfg_auth_enabled: bool = True


def _auth_active() -> bool:
    """Whether auth (Host + token) is enforced. Auth is INACTIVE (full bypass) when the
    env kill switch is a falsey word (read live so a test can toggle it) or the config
    kill switch disabled it (captured at registration); active otherwise."""
    if os.environ.get("HANNIBAL_API_AUTH", "").lower() in {"0", "off", "false", "no"}:
        return False
    return _cfg_auth_enabled


def is_loopback_host(host: str | None) -> bool:
    """True only for a loopback Host header. Anti-DNS-rebinding: a rebound origin
    resolves to the box but arrives with a public Host, so we accept only known
    loopback names. Missing/garbage => False (deny)."""
    if not host:
        return False
    h = host.strip().lower()
    # Strip an optional trailing :port before matching. Two traps to avoid:
    #  - A bracketed IPv6 literal ("[::1]:8000"): the port colon is AFTER the "]", so
    #    key off "]" and keep everything up to it.
    #  - Only strip a ":port" when there is EXACTLY ONE colon and the tail is all
    #    digits. Otherwise "localhost:5173.evil.com" would rsplit down to "localhost"
    #    and FALSE-ACCEPT, and a bare IPv6 like "::1" (multiple colons, no port) would
    #    be mangled to ":" and FALSE-REJECT.
    if h.startswith("["):
        end = h.find("]")
        if end != -1:
            h = h[: end + 1]  # keep "[::1]", drop any ":port" after it
    elif h.count(":") == 1:
        head, _, tail = h.partition(":")
        if tail.isdigit():
            h = head  # "127.0.0.1:8000" -> "127.0.0.1"
    return h in {"127.0.0.1", "localhost", "::1", "[::1]"}


def register_auth_middleware(app, get_cfg) -> None:
    """Register the HTTP auth middleware. `get_cfg` is called ONCE here to resolve the
    config kill-switch (the hot path must not re-read config.yaml per request). The env
    kill-switch is still honored live in _auth_active. Register this right after the CORS
    middleware so it runs first."""
    global _cfg_auth_enabled
    try:
        _cfg_auth_enabled = bool(get_cfg().server.auth_enabled)
    except Exception:  # any config error keeps auth ON (fail closed)
        _cfg_auth_enabled = True

    @app.middleware("http")
    async def _auth(request: Request, call_next):
        # 1. Full bypass when auth is inactive (lab/CI kill switch).
        if not _auth_active():
            return await call_next(request)

        # 2. Host allowlist — applies to EVERY path, the only rebinding guard the
        #    tokenless shell/asset routes get.
        if not is_loopback_host(request.headers.get("host")):
            return JSONResponse(status_code=400, content={"detail": "bad host"})

        # 3. CORS preflight carries no cookie; let it through (CORS middleware
        #    already answered it, but a stray OPTIONS must not 401).
        if request.method == "OPTIONS":
            return await call_next(request)

        # 4. Decide whether this path needs the token. The SPA shell ("/",
        #    "/assets/*", the catch-all) is tokenless — Host-checked only.
        path = request.url.path
        needs_token = (
            (path.startswith("/api/") and path not in _TOKENLESS_API)
            or path in _PROTECTED_EXTRA
        )

        # 5. Enforce the cookie on protected paths.
        if needs_token and not token_matches(request.cookies.get(COOKIE_NAME)):
            return JSONResponse(status_code=401, content={"detail": "unauthorized"})

        return await call_next(request)


def require_ws(websocket) -> bool:
    """Auth gate for WebSocket endpoints. Returns True if the connection may
    proceed. The HTTP middleware does NOT cover WebSocket scope, so every WS
    endpoint must call this and, on False, close(1008) WITHOUT accepting."""
    if not _auth_active():
        return True
    return is_loopback_host(websocket.headers.get("host")) and token_matches(
        websocket.cookies.get(COOKIE_NAME)
    )


router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.get("/bootstrap")
async def bootstrap(request: Request, k: str = ""):
    """One-shot grant: exchange the API token (query param) for the hb_auth cookie,
    then redirect to the app root. Host is already verified by the middleware."""
    if not token_matches(k):
        # No Set-Cookie on failure.
        return JSONResponse(status_code=401, content={"detail": "unauthorized"})
    # Redirect to the RELATIVE root so dev stays on :5173 and prod on :8000.
    resp = RedirectResponse(url="/", status_code=302)
    resp.set_cookie(
        key=COOKIE_NAME,
        value=k,
        max_age=_MAX_AGE,
        path="/",
        httponly=True,      # not readable from JS (defends against XSS token theft)
        samesite="strict",  # never rides a cross-site request
        secure=False,       # plain http on loopback — no TLS to gate on
        # NO domain: host-only cookie, so it never rides to a rebound origin and is
        # port-agnostic across :8000 (prod) and :5173 (dev).
    )
    resp.headers["Referrer-Policy"] = "no-referrer"  # keep ?k=<token> out of Referer
    return resp


@router.get("/status")
async def status(request: Request):
    """Whether the caller is authenticated. Returns true when auth is inactive."""
    if not _auth_active():
        return {"authenticated": True}
    return {"authenticated": bool(token_matches(request.cookies.get(COOKIE_NAME)))}
