"""LLM settings: read and update the `llm` section of config.yaml.

The api_key itself is never written to disk by this route. If supplied, it
is set on the running process's environment so subsequent agent calls pick
it up. Persist it across restarts via the user's shell / .env.
"""
from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from src.config import ConfigNotMapping, get_config, patch_config_file
from src.recon.autonomy import clamp_select_top_n, normalize
from src.safeguards import secrets
from src.safeguards.llm_secret import is_safe_env_name

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/settings", tags=["settings"])

_CONFIG_PATH = Path("config.yaml")


async def _patch_config(mutate: Callable[[dict], None]) -> dict:
    """Apply ``mutate(raw)`` to config.yaml via the shared durable/atomic/locked writer
    (src.config.patch_config_file), run OFF the event loop (it fsyncs and takes a blocking lock).
    Translates its errors to HTTP responses; returns the written mapping so a caller can read back
    what it wrote (e.g. the resolved api_key_env)."""
    try:
        return await asyncio.to_thread(patch_config_file, mutate, path=_CONFIG_PATH)
    except FileNotFoundError:
        raise HTTPException(status_code=500, detail="config.yaml not found")
    except ConfigNotMapping:
        raise HTTPException(status_code=500, detail="config.yaml is not a mapping")


ALLOWED_PROVIDERS = {"anthropic", "openai", "openai_compatible", "bedrock", "claude_code",
                     "grok", "gemini", "openrouter"}


class LLMSettings(BaseModel):
    provider: str
    model: str
    api_key_env: str
    base_url: Optional[str] = None
    verify_ssl: bool = True
    aws_region: Optional[str] = None
    aws_profile: Optional[str] = None
    temperature: float = 0.1
    max_tokens: int = 4096
    # Trim the chat prompt for small/local models. Off by default.
    compact_context: bool = False
    api_key_set: bool = False


class LLMTestResult(BaseModel):
    ok: bool
    provider: str
    model: str
    latency_ms: Optional[int] = None
    reply: Optional[str] = None
    error: Optional[str] = None


class LLMSettingsUpdate(BaseModel):
    provider: Optional[str] = None
    model: Optional[str] = None
    api_key_env: Optional[str] = None
    base_url: Optional[str] = Field(default=None)
    verify_ssl: Optional[bool] = None
    aws_region: Optional[str] = Field(default=None)
    aws_profile: Optional[str] = Field(default=None)
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None
    compact_context: Optional[bool] = None
    # Secret. Sets os.environ for the running process AND is persisted encrypted at
    # rest (data/llm_key.enc) so it survives restarts — never written to config.yaml.
    api_key: Optional[str] = None

    @field_validator("api_key_env")
    @classmethod
    def _safe_api_key_env(cls, v: Optional[str]) -> Optional[str]:
        # api_key_env names the env var the secret is written to (os.environ[name]).
        # Restrict it to a provider-key shape so a request can't poison a
        # process-critical var (PATH, LD_PRELOAD, HTTPS_PROXY, …). See audit M5.
        # Empty/blank clears the key-env (keyless providers like claude_code) — allow it;
        # only a non-blank name must match the safe provider-key shape.
        if v is not None and v.strip() and not is_safe_env_name(v):
            raise ValueError("api_key_env must be an uppercase env var ending in KEY or TOKEN")
        return v


@router.get("/llm", response_model=LLMSettings)
async def get_llm_settings() -> LLMSettings:
    cfg = get_config().llm
    return LLMSettings(
        provider=cfg.provider,
        model=cfg.model,
        api_key_env=cfg.api_key_env,
        base_url=cfg.base_url,
        verify_ssl=cfg.verify_ssl,
        aws_region=cfg.aws_region,
        aws_profile=cfg.aws_profile,
        temperature=cfg.temperature,
        max_tokens=cfg.max_tokens,
        compact_context=cfg.compact_context,
        api_key_set=bool(os.environ.get(cfg.api_key_env)),
    )


def _clean_llm_error(e: Exception) -> str:
    """Compact, human-readable one-liner from a provider/transport exception, with any
    inline secret masked before it reaches the client / UI. Provider errors embed the request
    URL, headers, or the API key in free-form prose; clean_error layers the structural redactor
    (URL creds, headers, `?key=`) with the secret-pattern redactor (AIza…/sk-…/ghp_…) so the key
    is masked in whatever shape the provider used."""
    from src.safeguards.redact import clean_error
    return clean_error(e, 300)


@router.post("/llm/test", response_model=LLMTestResult)
async def test_llm_connection() -> LLMTestResult:
    """Send a tiny prompt to the currently-saved model and report whether it answers.

    Reflects config.yaml as saved (test after Save). Never raises — every failure is
    returned as ok=false with a readable error so the UI can show it inline.
    """
    import asyncio
    import time

    from langchain_core.messages import HumanMessage

    from src.llm.provider import get_chat_model

    cfg = get_config()
    provider = cfg.llm.provider
    model_name = cfg.llm.model

    try:
        model = get_chat_model(cfg)
    except Exception as e:  # config/build error (bad provider, missing dep, etc.)
        return LLMTestResult(ok=False, provider=provider, model=model_name,
                             error=_clean_llm_error(e))

    start = time.perf_counter()
    try:
        resp = await asyncio.wait_for(
            model.ainvoke([HumanMessage(content="Reply with exactly: OK")]),
            timeout=90.0,
        )
    except asyncio.TimeoutError:
        return LLMTestResult(ok=False, provider=provider, model=model_name,
                             error="Timed out after 90s. Endpoint unreachable or model too slow to respond.")
    except Exception as e:
        return LLMTestResult(ok=False, provider=provider, model=model_name,
                             error=_clean_llm_error(e))

    latency_ms = int((time.perf_counter() - start) * 1000)
    content = getattr(resp, "content", resp)
    reply = content if isinstance(content, str) else str(content)
    return LLMTestResult(ok=True, provider=provider, model=model_name,
                         latency_ms=latency_ms, reply=reply.strip()[:200])


@router.patch("/llm", response_model=LLMSettings)
async def update_llm_settings(payload: LLMSettingsUpdate) -> LLMSettings:
    if payload.provider is not None and payload.provider not in ALLOWED_PROVIDERS:
        raise HTTPException(
            status_code=400,
            detail=f"provider must be one of {sorted(ALLOWED_PROVIDERS)}",
        )

    def _apply(raw: dict) -> None:
        llm = dict(raw.get("llm") or {})
        for field in ("provider", "model", "api_key_env", "verify_ssl", "temperature",
                      "max_tokens", "compact_context"):
            val = getattr(payload, field)
            if val is not None:
                llm[field] = val
        # base_url / aws_region / aws_profile are optional — an explicit empty string removes them.
        for opt in ("base_url", "aws_region", "aws_profile"):
            val = getattr(payload, opt)
            if val is not None:
                if val.strip():
                    llm[opt] = val.strip()
                else:
                    llm.pop(opt, None)
        raw["llm"] = llm

    llm = ((await _patch_config(_apply)).get("llm")) or {}

    # Set the secret in-process so the next chat turn can authenticate. Persist it
    # encrypted at rest ONLY when the vault is unlocked; if locked, it still works
    # for this session but the operator must unlock to make it survive a restart.
    if payload.api_key is not None and payload.api_key.strip():
        env_name = llm.get("api_key_env") or "ANTHROPIC_API_KEY"
        # Belt-and-suspenders: the field validator already rejects unsafe names on
        # input, but env_name may come from a pre-existing config.yaml — never write
        # os.environ for a name outside the provider-key shape. See audit M5.
        if not is_safe_env_name(env_name):
            raise HTTPException(422, f"Unsafe api_key_env in config: {env_name!r}")
        secret_val = payload.api_key.strip()
        os.environ[env_name] = secret_val
        if secrets.secret_available():
            from src.safeguards import llm_secret
            llm_secret.save_llm_key(env_name, secret_val)
            llm_secret.mark_applied(env_name)   # so /vault/lock revokes it too
            log.info("LLM API key set in-process and persisted for env var %s", env_name)
        else:
            log.warning("LLM API key set in-process only for %s — vault locked, not persisted",
                        env_name)

    return await get_llm_settings()


# ── Distributed egress (osint.egress) ────────────────────────────────────────
# Read/write the proxy pool the active-recon funnel rotates over so no single
# source IP shows the whole-cohort fan-out. Empty pool = disabled (direct).
ALLOWED_EGRESS_POLICIES = {"per-host", "round-robin"}
_ALLOWED_PROXY_SCHEMES = ("socks5://", "socks5h://", "socks4://", "http://", "https://")


class EgressSettings(BaseModel):
    proxies: list[str] = []
    policy: str = "per-host"


class EgressSettingsUpdate(BaseModel):
    proxies: Optional[list[str]] = None
    policy: Optional[str] = None


def _clean_proxies(raw: list[str]) -> list[str]:
    """Trim, drop blanks, de-dupe (order-preserving), and validate each proxy URL's
    scheme. Raises HTTPException(400) on an entry with an unsupported scheme so a typo
    can't silently disable egress at scan time."""
    out: list[str] = []
    seen: set[str] = set()
    for entry in raw:
        p = (entry or "").strip()
        if not p:
            continue
        if not p.lower().startswith(_ALLOWED_PROXY_SCHEMES):
            raise HTTPException(
                status_code=400,
                detail=f"proxy '{p}' must start with one of {', '.join(_ALLOWED_PROXY_SCHEMES)}",
            )
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


# ── Execution / scope enforcement (execution.enforce_scope) ──────────────────
# Read/write the operator-command scope gate. Off = the command tab runs against any
# target (audit trail + warning banner stay). The autonomous engine is always gated.

class ExecutionSettings(BaseModel):
    enforce_scope: bool = True


class ExecutionSettingsUpdate(BaseModel):
    enforce_scope: Optional[bool] = None


@router.get("/execution", response_model=ExecutionSettings)
async def get_execution_settings() -> ExecutionSettings:
    return ExecutionSettings(enforce_scope=get_config().execution.enforce_scope)


@router.patch("/execution", response_model=ExecutionSettings)
async def update_execution_settings(payload: ExecutionSettingsUpdate) -> ExecutionSettings:
    if payload.enforce_scope is None:
        return await get_execution_settings()

    def _apply(raw: dict) -> None:
        execution = dict(raw.get("execution") or {})
        execution["enforce_scope"] = bool(payload.enforce_scope)
        raw["execution"] = execution

    await _patch_config(_apply)

    if not payload.enforce_scope:
        log.warning("Scope enforcement DISABLED for operator commands via Settings")
    return await get_execution_settings()


# ── Recon Engine autonomy (recon.autonomy / recon.select_top_n) ──────────────
# The default graded-autonomy dial level for a recon run + the SELECT top-N auto-promotion
# cap (docs/prd/recon-engine.md, ADR R3/R4). A bad dial value degrades to the safe default
# via the config model's normalizer; the active funnel's hard gates/StealthGovernor are
# independent of this setting and always enforced.

class ReconSettings(BaseModel):
    autonomy: str
    select_top_n: int


class ReconSettingsUpdate(BaseModel):
    autonomy: Optional[str] = None
    select_top_n: Optional[int] = None


@router.get("/recon", response_model=ReconSettings)
async def get_recon_settings() -> ReconSettings:
    rc = get_config().recon
    return ReconSettings(autonomy=rc.autonomy, select_top_n=rc.select_top_n)


@router.patch("/recon", response_model=ReconSettings)
async def update_recon_settings(payload: ReconSettingsUpdate) -> ReconSettings:
    if payload.autonomy is None and payload.select_top_n is None:
        return await get_recon_settings()

    def _apply(raw: dict) -> None:
        # Guard a hand-edited non-mapping `recon:` scalar (dict(scalar) would raise a 500).
        existing = raw.get("recon")
        recon = dict(existing) if isinstance(existing, dict) else {}
        if payload.autonomy is not None:
            # Canonicalize on disk too (same normalizer the ReconConfig model uses on read, so
            # the two can't drift) — config.yaml never stores a garbage dial level.
            recon["autonomy"] = normalize(payload.autonomy).value
        if payload.select_top_n is not None:
            recon["select_top_n"] = clamp_select_top_n(payload.select_top_n)   # floor 1, ceiling MAX
        raw["recon"] = recon

    await _patch_config(_apply)
    return await get_recon_settings()


# ── Operator identity (operator.name) ────────────────────────────────────────
# The human operator's name — set at install, editable here, shown as the Operator on
# hand-run commands in the audit log's spreadsheet export. Blank falls back to "operator".

class OperatorSettings(BaseModel):
    name: str = "operator"


class OperatorSettingsUpdate(BaseModel):
    name: Optional[str] = None


@router.get("/operator", response_model=OperatorSettings)
async def get_operator_settings() -> OperatorSettings:
    return OperatorSettings(name=get_config().operator.name or "operator")


@router.patch("/operator", response_model=OperatorSettings)
async def update_operator_settings(payload: OperatorSettingsUpdate) -> OperatorSettings:
    if payload.name is None:
        return await get_operator_settings()

    def _apply(raw: dict) -> None:
        operator = dict(raw.get("operator") or {})
        operator["name"] = payload.name.strip() or "operator"   # blank resets to the default
        raw["operator"] = operator

    await _patch_config(_apply)

    return await get_operator_settings()


@router.get("/egress", response_model=EgressSettings)
async def get_egress_settings() -> EgressSettings:
    eg = get_config().osint.egress
    return EgressSettings(proxies=list(eg.proxies), policy=eg.policy)


@router.patch("/egress", response_model=EgressSettings)
async def update_egress_settings(payload: EgressSettingsUpdate) -> EgressSettings:
    if payload.policy is not None and payload.policy not in ALLOWED_EGRESS_POLICIES:
        raise HTTPException(
            status_code=400,
            detail=f"policy must be one of {sorted(ALLOWED_EGRESS_POLICIES)}",
        )

    def _apply(raw: dict) -> None:
        osint = dict(raw.get("osint") or {})
        egress = dict(osint.get("egress") or {})
        if payload.proxies is not None:
            egress["proxies"] = _clean_proxies(payload.proxies)
        if payload.policy is not None:
            egress["policy"] = payload.policy
        osint["egress"] = egress
        raw["osint"] = osint

    await _patch_config(_apply)

    return await get_egress_settings()


# ── DefectDojo integration (defectdojo) ──────────────────────────────────────
# Read/write the DefectDojo push connection. The API token itself is never written to
# config.yaml — only api_key_env (the var name) is persisted; the token value goes to
# os.environ (guarded by is_safe_env_name) and, when the vault is unlocked, is persisted
# encrypted at rest exactly like the LLM key. GET reports whether the token is set.
ALLOWED_DD_SEVERITIES = {"Info", "Low", "Medium", "High", "Critical"}


class DefectDojoSettings(BaseModel):
    enabled: bool = False
    base_url: str = ""
    api_key_env: str = "DEFECTDOJO_API_KEY"
    product_name: str = ""
    engagement_name: str = ""
    verify_tls: bool = True
    minimum_severity: str = "Info"
    scan_type: str = "SARIF"
    close_old_findings: bool = False
    api_key_set: bool = False


class DefectDojoSettingsUpdate(BaseModel):
    enabled: Optional[bool] = None
    base_url: Optional[str] = None
    api_key_env: Optional[str] = None
    product_name: Optional[str] = None
    engagement_name: Optional[str] = None
    verify_tls: Optional[bool] = None
    minimum_severity: Optional[str] = None
    scan_type: Optional[str] = None
    close_old_findings: Optional[bool] = None
    # Secret. Sets os.environ for the running process AND (vault unlocked) is persisted
    # encrypted at rest — never written to config.yaml.
    api_key: Optional[str] = None

    @field_validator("api_key_env")
    @classmethod
    def _safe_dd_key_env(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v.strip() and not is_safe_env_name(v):
            raise ValueError("api_key_env must be an uppercase env var ending in KEY or TOKEN")
        return v


@router.get("/defectdojo", response_model=DefectDojoSettings)
async def get_defectdojo_settings() -> DefectDojoSettings:
    cfg = get_config().defectdojo
    return DefectDojoSettings(
        enabled=cfg.enabled,
        base_url=cfg.base_url,
        api_key_env=cfg.api_key_env,
        product_name=cfg.product_name,
        engagement_name=cfg.engagement_name,
        verify_tls=cfg.verify_tls,
        minimum_severity=cfg.minimum_severity,
        scan_type=cfg.scan_type,
        close_old_findings=cfg.close_old_findings,
        api_key_set=bool(os.environ.get(cfg.api_key_env)),
    )


@router.patch("/defectdojo", response_model=DefectDojoSettings)
async def update_defectdojo_settings(payload: DefectDojoSettingsUpdate) -> DefectDojoSettings:
    if payload.minimum_severity is not None and payload.minimum_severity not in ALLOWED_DD_SEVERITIES:
        raise HTTPException(
            status_code=400,
            detail=f"minimum_severity must be one of {sorted(ALLOWED_DD_SEVERITIES)}",
        )

    def _apply(raw: dict) -> None:
        dd = dict(raw.get("defectdojo") or {})
        for field in ("enabled", "api_key_env", "verify_tls", "minimum_severity", "scan_type",
                      "close_old_findings"):
            val = getattr(payload, field)
            if val is not None:
                dd[field] = val
        # base_url / product_name / engagement_name are optional text — a blank clears them.
        for opt in ("base_url", "product_name", "engagement_name"):
            val = getattr(payload, opt)
            if val is not None:
                if val.strip():
                    dd[opt] = val.strip()
                else:
                    dd.pop(opt, None)
        raw["defectdojo"] = dd

    dd = ((await _patch_config(_apply)).get("defectdojo")) or {}

    # Set the token in-process so the next push can authenticate; persist it encrypted at
    # rest ONLY when the vault is unlocked. Never written to config.yaml.
    if payload.api_key is not None and payload.api_key.strip():
        env_name = dd.get("api_key_env") or "DEFECTDOJO_API_KEY"
        if not is_safe_env_name(env_name):
            raise HTTPException(422, f"Unsafe api_key_env in config: {env_name!r}")
        secret_val = payload.api_key.strip()
        os.environ[env_name] = secret_val
        if secrets.secret_available():
            from src.safeguards import llm_secret
            llm_secret.save_llm_key(env_name, secret_val)
            llm_secret.mark_applied(env_name)   # so /vault/lock revokes it too
            log.info("DefectDojo API token set in-process and persisted for env var %s", env_name)
        else:
            log.warning("DefectDojo API token set in-process only for %s — vault locked, not persisted",
                        env_name)

    return await get_defectdojo_settings()


@router.get("/wordlists")
async def get_wordlists() -> dict:
    """Content-discovery wordlists available on this host (seclists Web-Content)."""
    from src.osint.wordlists import list_wordlists, wordlist_summary
    return {"summary": wordlist_summary(), "wordlists": list_wordlists()}


@router.get("/user-agents")
async def get_user_agents() -> dict:
    """Current state of the browser User-Agent rotation (count, freshness, source, sample)."""
    from src.osint import user_agents
    return user_agents.repository_status()


@router.post("/user-agents/refresh")
async def refresh_user_agents() -> dict:
    """Pull current-browser-version User-Agents from the upstream feed, persist them, and
    reload the live rotation (no restart). Network fetch runs off the event loop."""
    from starlette.concurrency import run_in_threadpool
    from src.osint import user_agents
    from src.osint import http_client
    try:
        payload = await run_in_threadpool(user_agents.refresh_repository)
    except Exception as exc:  # network/upstream failure — leave the existing repository as-is
        raise HTTPException(status_code=503,
                            detail=f"User-Agent refresh failed: {str(exc)[:160]}")
    count = http_client.reload_personas()
    return {"ok": True, "count": count, "updated": payload.get("updated"),
            "source": payload.get("source"), "sample": payload.get("user_agents", [])[:4]}


# ── Vault: per-session unlock, recovery code, passphrase change, destructive reset ────────────
# The vault secret is held in memory only (never written to disk). It must be entered once per
# session to unlock the encrypted DB + LLM key + OSINT credentials. First run CREATES the vault
# (DEK/KEK scheme — see src.safeguards.secrets); later runs UNLOCK. A vault created under the DEK
# scheme can ALSO be unlocked by a one-time recovery code, and its passphrase can be changed in O(1).
class VaultStatus(BaseModel):
    initialized: bool   # a passphrase has been established (verifier exists)
    unlocked: bool      # a secret is in effect this session


class VaultUnlockResult(VaultStatus):
    # recovery_code is surfaced EXACTLY ONCE — on first-run create, on recover (the rotated
    # replacement), and on change-passphrase (the rotated replacement). Never re-shown, never logged.
    recovery_code: Optional[str] = None
    needs_new_passphrase: bool = False   # set by /vault/recover so the UI forces a passphrase change


class VaultUnlock(BaseModel):
    passphrase: str


class VaultRecover(BaseModel):
    recovery_code: str


class VaultChangePassphrase(BaseModel):
    new_passphrase: str


class VaultReset(BaseModel):
    confirm: str


# ── Brute-force / DoS brake for the unlock + recover scrypt paths ──────────────────────────────
# Shared, IP-keyed, in-process failed-attempt limiter (mirrors the Command Post lead-auth limiter):
# an attacker gets a bounded number of guesses per window before we short-circuit BEFORE the
# expensive scrypt derive. Applied to BOTH /vault/unlock (the feasible brute-force target) and
# /vault/recover. Lock-guarded for thread safety; a hard key cap bounds memory.
_VAULT_LOCKOUT_THRESHOLD = 5       # failures within the window before lockout
_VAULT_LOCKOUT_WINDOW = 300.0      # sliding window / lockout duration, seconds
_VAULT_LOCKOUT_MAX_KEYS = 4096     # hard cap on tracked keys — bounds memory
_vault_lockout_lock = threading.Lock()
_vault_lockout_fails: dict[str, list[float]] = {}


def _vault_client_ip(request: Request) -> str:
    """The client IP for the lockout key. The HC local API is loopback / single-operator, so we key
    on the transport peer only and never trust X-Forwarded-For — a client-supplied XFF could be
    rotated to mint a fresh lockout key per guess and defeat the brute-force brake."""
    return request.client.host if request.client else "-"


def _vault_locked_out(key: str) -> bool:
    """True when this IP has hit the failure threshold inside the window. Prunes aged-out failures
    so the lock clears itself after the window."""
    now = time.monotonic()
    with _vault_lockout_lock:
        fails = [t for t in _vault_lockout_fails.get(key, []) if t > now - _VAULT_LOCKOUT_WINDOW]
        if fails:
            _vault_lockout_fails[key] = fails
        else:
            _vault_lockout_fails.pop(key, None)
        return len(fails) >= _VAULT_LOCKOUT_THRESHOLD


def _vault_record_fail(key: str) -> None:
    now = time.monotonic()
    with _vault_lockout_lock:
        fails = [t for t in _vault_lockout_fails.get(key, []) if t > now - _VAULT_LOCKOUT_WINDOW]
        fails.append(now)
        _vault_lockout_fails[key] = fails
        if len(_vault_lockout_fails) > _VAULT_LOCKOUT_MAX_KEYS:
            cutoff = now - _VAULT_LOCKOUT_WINDOW
            for k in [k for k, v in _vault_lockout_fails.items() if not any(t > cutoff for t in v)]:
                _vault_lockout_fails.pop(k, None)


def _vault_record_success(key: str) -> None:
    with _vault_lockout_lock:
        _vault_lockout_fails.pop(key, None)


async def _arm_and_bootstrap(request: Request) -> None:
    """Shared post-unlock wiring for /vault/unlock AND /vault/recover so the two can never drift:
    load any persisted LLM key, arm encrypt-by-default, prime the derived keys, and run the DB
    bootstrap (booted-locked) or an in-place migration (already-bootstrapped) so the store ends up
    encrypted with its data preserved. On failure, roll back the arm (when safe) and RELOCK, then
    surface a 500 — never leave the vault unlocked-in-memory with a half-armed DB."""
    import asyncio

    from src import bootstrap
    from src.safeguards import llm_secret

    llm_secret.apply_persisted_llm_key(get_config().llm.api_key_env)

    armed = bootstrap.maybe_arm_encryption()
    bootstrap.maybe_arm_file_encryption()   # co-arm artifact/audit encryption (shares the opt-out env)
    try:
        secrets.set_db_key()
        secrets.set_file_key()
        if not getattr(request.app.state, "db_ready", False):
            if bootstrap.can_bootstrap():
                await bootstrap.post_unlock_bootstrap(request.app)   # runs the artifact sweep inside
        else:
            if armed:
                await asyncio.to_thread(bootstrap.run_init_db)   # migrate the already-open plaintext store
            # DB already bootstrapped this process: still migrate on-disk artifacts now.
            await asyncio.to_thread(bootstrap.sweep_artifacts_if_needed)
    except Exception:
        if armed:
            bootstrap.rollback_arm_if_safe()
        secrets.clear_session_passphrase()
        log.error("vault wiring: DB encryption arm/migration failed — reverted to locked", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="Could not enable database encryption; reverted to locked. See server logs.")


@router.get("/vault", response_model=VaultStatus)
async def vault_status() -> VaultStatus:
    return VaultStatus(initialized=secrets.is_initialized(),
                       unlocked=secrets.secret_available())


@router.post("/vault/unlock", response_model=VaultUnlockResult)
async def vault_unlock(body: VaultUnlock, request: Request) -> VaultUnlockResult:
    """Unlock (or, on first run, create) the vault with the operator passphrase.
    On success, load any persisted LLM key into the environment for this session, arm whole-DB
    encryption (encrypt-by-default, unless opted out), prime the DB key, and run the DB bootstrap
    or an in-place migration so the store ends up encrypted with its data preserved. On first-run
    CREATE the generated recovery code is returned ONCE in the response (never re-shown, never
    logged) so the operator can store it."""
    pw = (body.passphrase or "").strip()
    if not pw:
        raise HTTPException(status_code=400, detail="Passphrase must not be empty.")
    # Separate lockout bucket per endpoint: mistyping the passphrase must not lock out /vault/recover
    # (the operator needs recovery precisely when they've been failing the passphrase).
    lock_key = "unlock:" + _vault_client_ip(request)
    if _vault_locked_out(lock_key):
        raise HTTPException(status_code=429,
                            detail="Too many attempts. Wait a few minutes and try again.")
    created_code: Optional[str] = None
    try:
        if secrets.is_initialized():
            try:
                secrets.unlock(pw)
            except secrets.SecretsError:
                _vault_record_fail(lock_key)   # count only real credential failures (unlock is the target)
                raise
        else:
            # Upgrade/mismatch guard: if encrypted stores already exist but there is no
            # verifier, a fresh passphrase would orphan them (can never decrypt). Refuse
            # rather than silently lock the operator out of their existing keys. The DB salt is
            # included: an encrypted hannibal.db is keyed off the secret, so a fresh one
            # would make the DB permanently unreadable.
            orphan = [p for p in ("data/credentials.json.enc", "data/llm_key.enc", "data/.db_salt")
                      if Path(p).exists()]
            if orphan:
                raise HTTPException(
                    status_code=409,
                    detail="Encrypted data already exists without a passphrase verifier "
                           "(likely an older build or a different HANNIBAL_SECRET). Set "
                           "HANNIBAL_SECRET to the original passphrase, or remove "
                           f"{', '.join(orphan)} to start fresh.",
                )
            created_code = secrets.initialize_vault(pw)   # returns the one-time recovery code
    except secrets.SecretsError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _vault_record_success(lock_key)

    try:
        await _arm_and_bootstrap(request)
    except HTTPException:
        # If a FIRST-RUN create wired up unsuccessfully, roll the vault creation back too (the arm
        # rollback already ran inside _arm_and_bootstrap). Otherwise is_initialized() stays True and a
        # retry takes the unlock branch, which never re-shows the one-time recovery code — stranding a
        # code the operator never saw. Rolling back makes the retry a clean fresh create.
        if created_code is not None:
            secrets.rollback_vault_creation()
        raise
    return VaultUnlockResult(initialized=secrets.is_initialized(),
                             unlocked=secrets.secret_available(),
                             recovery_code=created_code)


@router.post("/vault/recover", response_model=VaultUnlockResult)
async def vault_recover(body: VaultRecover, request: Request) -> VaultUnlockResult:
    """Unlock with a recovery code when the passphrase is lost. The code is NOT rotated here — it
    stays valid until the operator sets a new passphrase (which mints and shows the replacement), so
    abandoning the forced set-new-passphrase step never locks the operator out. The response sets
    needs_new_passphrase=true. Rate-limited like unlock. Never logs the code."""
    code = (body.recovery_code or "").strip()
    if not code:
        raise HTTPException(status_code=400, detail="Recovery code must not be empty.")
    if not secrets.is_initialized():
        raise HTTPException(status_code=400, detail="Vault is not initialized.")
    if not secrets.recovery_available():
        raise HTTPException(status_code=400, detail="Recovery is not available for this vault.")
    lock_key = "recover:" + _vault_client_ip(request)   # own bucket, separate from /vault/unlock
    if _vault_locked_out(lock_key):
        raise HTTPException(status_code=429,
                            detail="Too many attempts. Wait a few minutes and try again.")
    try:
        secrets.recover(code)
    except secrets.SecretsError as exc:
        _vault_record_fail(lock_key)
        raise HTTPException(status_code=400, detail=str(exc))
    _vault_record_success(lock_key)

    await _arm_and_bootstrap(request)
    # No recovery_code in the response: recover() does not rotate the code (it stays valid until the
    # operator changes the passphrase, which returns the replacement). Prompt the change, don't force.
    return VaultUnlockResult(initialized=secrets.is_initialized(),
                             unlocked=secrets.secret_available(),
                             needs_new_passphrase=True)


@router.post("/vault/change-passphrase", response_model=VaultUnlockResult)
async def vault_change_passphrase(body: VaultChangePassphrase) -> VaultUnlockResult:
    """Change the operator passphrase (requires the vault UNLOCKED). O(1): rewrites only the key-wrap,
    re-encrypting NO data, and rotates the recovery code — the replacement is returned once. Never
    logs the passphrase or the code."""
    if not secrets.secret_available():
        raise HTTPException(status_code=409, detail="Unlock the vault before changing the passphrase.")
    # Length is enforced by secrets.change_passphrase (via _MIN_PASSPHRASE_LEN); don't duplicate the
    # literal here — a SecretsError below surfaces the same message as a 400.
    try:
        new_code = secrets.change_passphrase(body.new_passphrase or "")
    except secrets.SecretsError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return VaultUnlockResult(initialized=secrets.is_initialized(),
                             unlocked=secrets.secret_available(),
                             recovery_code=new_code)


@router.post("/vault/regenerate-recovery-code", response_model=VaultUnlockResult)
async def vault_regenerate_recovery_code() -> VaultUnlockResult:
    """Mint a fresh recovery code (requires the vault UNLOCKED) and return it ONCE. The escape hatch
    for when the one-time code was never saved — an interrupted first-run create, or a reload on the
    reveal panel. Invalidates the previous code. Never logs the code."""
    if not secrets.secret_available():
        raise HTTPException(status_code=409, detail="Unlock the vault before regenerating a recovery code.")
    try:
        new_code = secrets.regenerate_recovery_code()
    except secrets.SecretsError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return VaultUnlockResult(initialized=secrets.is_initialized(),
                             unlocked=secrets.secret_available(),
                             recovery_code=new_code)


@router.post("/vault/reset")
async def vault_reset(body: VaultReset, request: Request) -> dict:
    """DESTRUCTIVE, IRREVERSIBLE. Wipe the vault AND all engagement data so an operator locked out
    (forgotten passphrase, no recovery code) can start over. Requires body {"confirm":"RESET"} — NO
    passphrase (the operator can't supply one by definition). QUIESCES the DB first (lock the vault,
    revoke injected keys, mark the app not-ready + mid-migration, cancel the background loops) so
    nothing re-creates a plaintext DB mid-wipe, then deletes the files. KEEPS config.yaml, the CP
    certs, and data/api_token (so this session stays authenticated)."""
    if (body.confirm or "") != "RESET":
        raise HTTPException(status_code=400, detail='Send {"confirm":"RESET"} to confirm the wipe.')

    import asyncio

    from src import bootstrap, database
    from src.safeguards import llm_secret

    # QUIESCE FIRST — fail closed so no concurrent get_conn re-creates a plaintext DB mid-wipe.
    secrets.clear_session_passphrase()
    llm_secret.revoke_applied_keys()
    request.app.state.db_ready = False
    database._migrating = True            # keyed get_conn now fails closed too, until we clear it

    # Best-effort cancel + await the DB-reading background loops (they already no-op on a locked DB;
    # this stops them touching the tree at all during the wipe).
    for attr in ("scheduler_task", "team_sync_task"):
        task = getattr(request.app.state, attr, None)
        if task is not None:
            try:
                task.cancel()
                await task
            except (asyncio.CancelledError, Exception):
                pass
            setattr(request.app.state, attr, None)

    summary = await asyncio.to_thread(bootstrap.wipe_vault_files)

    # db_ready was already set False in the quiesce step above; just clear the bootstrap lock so the
    # NEXT create/unlock re-runs the full bootstrap on the fresh store.
    request.app.state._bootstrap_lock = None
    database._migrating = False

    log.warning("VAULT RESET performed — vault + engagement data wiped (%d deleted, %d failed)",
                len(summary.get("deleted", [])), len(summary.get("failed", [])))
    return {"reset": True,
            "initialized": secrets.is_initialized(),
            "unlocked": secrets.secret_available(),
            **summary}


@router.post("/vault/lock", response_model=VaultStatus)
async def vault_lock(request: Request) -> VaultStatus:
    """Lock the vault: drop the in-memory secret AND revoke any vault-injected
    API key from the process environment (the encrypted store stays on disk and
    returns on the next unlock). Keys from the real env / .env are left untouched.
    On an encrypted DB, checkpoint the WAL on a final keyed connection before the key is dropped."""
    import asyncio

    from src import bootstrap
    from src.safeguards import llm_secret

    await asyncio.to_thread(bootstrap.checkpoint_on_lock)   # while the key is still in effect
    llm_secret.revoke_applied_keys()
    secrets.clear_session_passphrase()   # also drops the cached DB key
    return VaultStatus(initialized=secrets.is_initialized(),
                       unlocked=secrets.secret_available())
