"""Load and expose application config from config.yaml."""
from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Callable, Optional

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from src.recon.autonomy import DEFAULT_AUTONOMY, DEFAULT_SELECT_TOP_N, clamp_select_top_n, normalize
from src.recon.caps import (
    DEFAULT_MAX_API_CALLS,
    DEFAULT_MAX_CONSECUTIVE_FAILURES,
    DEFAULT_MAX_HOSTS,
    DEFAULT_MAX_REQUESTS,
    DEFAULT_TIME_CAP_SECS,
    clamp_max_api_calls,
    clamp_max_consecutive_failures,
    clamp_max_hosts,
    clamp_max_requests,
    clamp_time_cap_secs,
)


class LLMConfig(BaseModel):
    provider: str = "openai"
    model: str = "gpt-4o"
    api_key_env: str = "OPENAI_API_KEY"
    base_url: Optional[str] = None
    # Skip TLS certificate verification (openai_compatible only). Opt-in, for
    # self-signed LOCAL endpoints such as an Ollama box behind a self-signed proxy.
    # Disables MITM protection — never enable for internet-facing keyed APIs.
    verify_ssl: bool = True
    # AWS Bedrock (provider: bedrock). Auth uses the standard AWS credential chain
    # (env vars, ~/.aws, or an instance role) — there is no api_key_env for Bedrock.
    # Region falls back to AWS_REGION / AWS_DEFAULT_REGION when left unset.
    aws_region: Optional[str] = None
    aws_profile: Optional[str] = None
    temperature: float = 0.1
    max_tokens: int = 4096
    # Compact-context mode: trim the chat prompt for small/local models (skip the ATT&CK
    # taxonomy on command turns, cap history) so a 7-14B isn't drowned in context it can't
    # use. Off by default; turn on for a small/local model, off for frontier cloud models.
    compact_context: bool = False


class ExecutionConfig(BaseModel):
    timeout_seconds: int = 300
    workspace_dir: str = "./workspaces"
    # Scope gating for OPERATOR-typed commands (the command tab). Defaults on. When set
    # false (via Settings), operator commands run against any target — the audit trail and
    # the command-tab warning banner remain. The autonomous engine (unattended runs) is
    # ALWAYS scope-gated regardless of this flag; it can never be disabled from here.
    enforce_scope: bool = True


class OperatorConfig(BaseModel):
    # The human operator's name/handle, set at install (scripts/setup.sh) and editable in
    # Settings. Shown as the Operator on hand-run commands in the audit log's spreadsheet
    # export. Defaults to "operator" when left blank.
    name: str = "operator"


class DatabaseConfig(BaseModel):
    path: str = "./hannibal.db"


class AuditConfig(BaseModel):
    log_file: str = "./audit.log"


class ToolsConfig(BaseModel):
    definitions_dir: str = "./tools"


class AttackConfig(BaseModel):
    data_file: str = "./data/attack_enterprise.json"


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8000
    static_dir: str = "./frontend/dist"
    # Cross-origin allowlist for the API. The bundled frontend calls /api on its OWN
    # origin (relative URLs), so it never needs CORS — this only widens access for a
    # SEPARATE origin (e.g. a Vite dev server). Empty = loopback origins on `port`
    # only. NEVER set "*": with credentials that reflects every origin and lets any
    # web page drive this API cross-origin. See audit finding H1.
    cors_origins: list[str] = []
    # Local-API auth (audit Critical #1). When True (default), a Host allowlist +
    # an hb_auth token cookie gate the API. Lab/CI kill-switch: set False (or env
    # HANNIBAL_API_AUTH=off) and the API is unauthenticated.
    auth_enabled: bool = True


class EgressConfig(BaseModel):
    # Distributed egress for ACTIVE target recon: a pool of proxy URLs the funnel rotates
    # over so no single source IP shows the whole-cohort fan-out. Empty = disabled (every
    # request leaves direct, exactly as before). Blend quality = pool quality (FireProx /
    # residential best; datacenter/VPS moderate; Tor exits are blocklisted — avoid).
    proxies: list[str] = []          # e.g. ["socks5://1.2.3.4:1080", "http://user:pass@h:port"]
    policy: str = "per-host"         # per-host (stable host→proxy) | round-robin


class OSINTConfig(BaseModel):
    dehashed_email_env: str = "DEHASHED_EMAIL"
    dehashed_api_key_env: str = "DEHASHED_API_KEY"
    hibp_api_key_env: str = "HIBP_API_KEY"
    shodan_api_key_env: str = "SHODAN_API_KEY"
    censys_api_id_env: str = "CENSYS_API_ID"
    censys_api_secret_env: str = "CENSYS_API_SECRET"
    numverify_api_key_env: str = "NUMVERIFY_API_KEY"
    abuseipdb_api_key_env: str = "ABUSEIPDB_API_KEY"
    # CVE enrichment providers (multi-source discovery + signal overlays). NVD is keyless but a
    # key lifts its rate limit; VulnCheck (NVD++ + exploit intel) and CVE Crowd (trending) are
    # keyed; GHSA reuses github_api_key. All optional — a missing key silently skips its provider.
    nvd_api_key_env: str = "NVD_API_KEY"
    vulncheck_api_key_env: str = "VULNCHECK_API_KEY"
    cvecrowd_api_key_env: str = "CVECROWD_API_KEY"
    circl_api_key_env: str = "CIRCL_API_KEY"
    # Opt-in CIRCL Vulnerability-Lookup overlay: marks already-found CVEs exploited when a
    # known-exploited catalogue it aggregates lists them (CISA KEV, ENISA, Shadowserver, ...),
    # and names those catalogues. Off by default: a third-party call per lookup, tight rate limit.
    circl_signals: bool = False
    # Enabled discovery providers + order for source="auto" (best-provenance first). Empty = the
    # built-in default order. Names: vulncheck, nvd, osv, euvd, ghsa, cvedb. Keyed providers still
    # only run when their credential is present. searchsploit is always the offline fallback.
    cve_sources: list[str] = []
    # Opt-in high-stealth mode: route browser-like fetches through curl_cffi so the TLS
    # ClientHello (JA3/JA4) matches a real Chrome — defeats JA3-fingerprinting WAFs that
    # block Python's httpx regardless of headers. No effect unless curl_cffi is installed.
    tls_impersonate: bool = False
    egress: EgressConfig = Field(default_factory=EgressConfig)

    @model_validator(mode="before")
    @classmethod
    def _drop_null_sections(cls, data):
        # Same guard as AppConfig, one level down: a commented-out sub-block (e.g.
        # `egress:` with only comments under it) parses as YAML null. Treat a null
        # nested section as absent so its model default applies instead of failing
        # validation on None-vs-model.
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if v is not None}
        return data


class GophishConfig(BaseModel):
    base_url: str = ""
    api_key_env: str = "GOPHISH_API_KEY"
    # Secure by default: verify the GoPhish server's TLS certificate. Set False ONLY
    # for a self-signed lab server you trust — this channel carries the admin API key
    # and recipient PII, so an unverified TLS session is MITM-able. See audit H4.
    verify_tls: bool = True


class CommandPostConfig(BaseModel):
    """Connection to a remote Command Post (team server). This Hannibal is a CLIENT
    that pushes its own findings up over mTLS; it never hosts a hub or manages the
    roster (that's the Command Post's job). The cert/key/ca are file PATHS to PEMs
    minted by the team's CA — not secrets, so they live in config.yaml. The operator
    presents their client cert to the CP, which derives identity from it; operator_id
    must match the cert's CN (operator:<id>) / SAN (<id>@team)."""
    enabled: bool = False
    base_url: str = ""             # e.g. https://command-post.team:8443
    operator_id: str = ""          # must match the client cert identity
    client_cert: str = ""          # path to the operator's client leaf PEM
    client_key: str = ""           # path to the operator's client key PEM
    ca_cert: str = ""              # path to the team CA bundle PEM
    # Verify the CP's server cert against ca_cert. Keep True; only a trusted lab CA
    # should ever set this False (this channel carries findings + the command log).
    verify_tls: bool = True
    # Auto-sync: when enabled AND connected, a background loop in the Hannibal server
    # periodically PUSHES this instance's findings/commands/audit up and PULLS teammates'
    # findings down for every local engagement, so the team view stays current with no manual
    # button. Default on (turning it off restores the manual buttons). The interval is floored
    # at 30s (see src/team_server/autosync.py) so it can never hammer the Command Post.
    auto_sync: bool = True
    auto_sync_interval_seconds: int = 60


class DefectDojoConfig(BaseModel):
    """Connection to a DefectDojo instance for pushing findings (as SARIF) into its
    import/reimport-scan API. Like OSINTConfig/LLMConfig, the API TOKEN is never written to
    config.yaml — only api_key_env (the name of the env var holding the token) is persisted;
    the value is read from os.environ[api_key_env] at push time. This channel exfiltrates
    findings, so verify_tls defaults on — turn it off only for a trusted lab instance."""
    enabled: bool = False
    base_url: str = ""                 # e.g. https://defectdojo.team
    api_key_env: str = "DEFECTDOJO_API_KEY"
    product_name: str = ""             # blank -> the Hannibal engagement name at push time
    engagement_name: str = ""          # blank -> the Hannibal engagement name at push time
    verify_tls: bool = True
    minimum_severity: str = "Info"
    scan_type: str = "SARIF"
    close_old_findings: bool = False


class ReconConfig(BaseModel):
    """Recon Engine autonomy settings (docs/prd/recon-engine.md, ADR R3/R4).

    `autonomy` is the default graded-autonomy dial level for a recon run — approve-each |
    approve-per-phase | auto-within-scope. An unknown/garbage value degrades to the safe
    default (same normalize() the runtime uses) instead of failing config load. `select_top_n`
    caps how many top-scored hosts SELECT auto-promotes into active scanning under
    auto-within-scope; floored at 1 (0 would make the dial auto-promote nothing)."""
    autonomy: str = DEFAULT_AUTONOMY.value
    select_top_n: int = DEFAULT_SELECT_TOP_N
    # Stop / budget caps (ADR R6, src.recon.caps) — a run that hits one ends 'capped'. Always on:
    # each is clamped into a finite range with a floor >= 1, so no value disables a cap.
    time_cap_secs: int = DEFAULT_TIME_CAP_SECS                          # run (driving) time; pauses don't count
    max_hosts: int = DEFAULT_MAX_HOSTS                                  # alive hosts into the active funnel
    max_requests: int = DEFAULT_MAX_REQUESTS                            # governor requests + batched-pass hosts
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES    # failures in a row, no pass between
    max_api_calls: int = DEFAULT_MAX_API_CALLS                          # outbound requests + tool launches, passive phase

    # mode="before": these run BEFORE pydantic's str/int type check, so a null, wrong-type, or
    # garbage value in config.yaml is salvaged to a safe value rather than raising a
    # ValidationError that would fail the whole config load.
    @field_validator("autonomy", mode="before")
    @classmethod
    def _normalize_autonomy(cls, v):
        return normalize(v).value   # normalize() handles None / non-str → DEFAULT_AUTONOMY

    @field_validator("select_top_n", mode="before")
    @classmethod
    def _clamp_select_top_n(cls, v):
        # Clamp to [1, MAX_SELECT_TOP_N]; null / non-numeric → the default cap. The ceiling
        # keeps the safety cap itself bounded (a 1e8 value can't defeat the dial).
        return clamp_select_top_n(v)

    # Same salvage rule for the run caps: out-of-range → clamped, null / garbage → the default.
    @field_validator("time_cap_secs", mode="before")
    @classmethod
    def _clamp_time_cap_secs(cls, v):
        return clamp_time_cap_secs(v)

    @field_validator("max_hosts", mode="before")
    @classmethod
    def _clamp_max_hosts(cls, v):
        return clamp_max_hosts(v)

    @field_validator("max_requests", mode="before")
    @classmethod
    def _clamp_max_requests(cls, v):
        return clamp_max_requests(v)

    @field_validator("max_consecutive_failures", mode="before")
    @classmethod
    def _clamp_max_consecutive_failures(cls, v):
        return clamp_max_consecutive_failures(v)

    @field_validator("max_api_calls", mode="before")
    @classmethod
    def _clamp_max_api_calls(cls, v):
        return clamp_max_api_calls(v)


class AppConfig(BaseModel):
    llm: LLMConfig = Field(default_factory=LLMConfig)
    execution: ExecutionConfig = Field(default_factory=ExecutionConfig)
    operator: OperatorConfig = Field(default_factory=OperatorConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    attack: AttackConfig = Field(default_factory=AttackConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)
    osint: OSINTConfig = Field(default_factory=OSINTConfig)
    gophish: GophishConfig = Field(default_factory=GophishConfig)
    command_post: CommandPostConfig = Field(default_factory=CommandPostConfig)
    defectdojo: DefectDojoConfig = Field(default_factory=DefectDojoConfig)
    recon: ReconConfig = Field(default_factory=ReconConfig)

    @model_validator(mode="before")
    @classmethod
    def _drop_null_sections(cls, data):
        # A section header with only commented-out children (e.g. `osint:` with every
        # line a comment) parses as YAML null. Treat a null section as absent so its
        # model default applies, instead of failing validation on None-vs-dict.
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if v is not None}
        return data


_config: Optional[AppConfig] = None


def load_config(path: str = "config.yaml") -> AppConfig:
    global _config
    config_path = Path(path)
    if not config_path.exists():
        example = Path("config.yaml.example")
        if example.exists():
            raise FileNotFoundError(
                f"config.yaml not found. Copy config.yaml.example to config.yaml and fill in your values."
            )
        _config = AppConfig()
        return _config

    with open(config_path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    _config = AppConfig.model_validate(raw)
    return _config


def get_config() -> AppConfig:
    return load_config()


def get_api_key(cfg: LLMConfig) -> Optional[str]:
    return os.environ.get(cfg.api_key_env)


_CONFIG_WRITE_LOCK = threading.Lock()


class ConfigNotMapping(ValueError):
    """Raised by patch_config_file when config.yaml's top level is not a mapping. A ValueError
    subclass (back-compatible) but distinct, so a caller translates ONLY this — not an unrelated
    ValueError from a mutate callback — into a 'config is not a mapping' response."""


def patch_config_file(mutate: Callable[[dict], None], *, path: str | Path = "config.yaml") -> dict:
    """Load a YAML config file, apply ``mutate(raw)`` to its top-level mapping in place, and write
    it back with a durable, atomic, serialized replace. This is the ONE place config.yaml is
    rewritten — the settings and team-server routes both go through it. Blocking (fsync + a
    process-wide lock), so async callers must run it off the event loop (asyncio.to_thread).

    Durability/atomicity: the new content goes to a UNIQUE temp in the same directory, is flushed +
    fsync'd, os.replace'd over the target (atomic on one filesystem), then the parent directory is
    fsync'd so the rename itself survives power loss. The temp is removed if the write fails, and
    the existing file's permission bits are preserved (mkstemp would otherwise make it 0600). The
    lock serializes the whole read-modify-write so concurrent writers can't lost-update.

    Returns the written mapping (so a caller can read back what it wrote, e.g. a resolved
    api_key_env). Raises FileNotFoundError if the file is missing and ConfigNotMapping if its top
    level is not a mapping. NOTE: a symlink `path` is replaced by a regular file — fine for HC's
    regular-file config.yaml; resolve the link first if a symlinked config is ever adopted."""
    p = Path(path)
    with _CONFIG_WRITE_LOCK:
        if not p.exists():
            raise FileNotFoundError(f"{p} not found")
        with open(p, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        if not isinstance(raw, dict):
            raise ConfigNotMapping(f"{p} is not a mapping")
        mutate(raw)
        fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".yaml.tmp", dir=str(p.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                yaml.safe_dump(raw, f, sort_keys=False, default_flow_style=False)
                f.flush()
                os.fsync(f.fileno())
            try:                                   # keep the file's own mode, not mkstemp's 0600
                os.chmod(tmp, os.stat(p).st_mode & 0o777)
            except OSError:
                pass
            os.replace(tmp, p)
        except BaseException:                      # never leave a partial temp behind
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        # fsync the directory so the rename itself (not just the file data) is durable on power loss.
        try:
            dfd = os.open(str(p.parent), os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:                            # directory fsync unsupported on some platforms
            pass
    return raw
