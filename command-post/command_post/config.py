"""Centralized configuration — every environment read the Command Post makes lives
here, so the app factory just consumes typed values instead of scattering os.environ
lookups across the handlers.

  DATABASE_URL              -> Postgres DSN; unset = in-memory store (tests/dev)
  COMMAND_POST_TRUST_FILE   -> /certs/trust.json (cert-init writes it); the SINGLE
                               source of trust once the mTLS stack is up
  COMMAND_POST_TRUSTED_FPS  -> "fp1,fp2"                 (env fallback for tests)
  COMMAND_POST_RBAC         -> "alice:eng-1|eng-2,bob:eng-1"   (env fallback)
  COMMAND_POST_VIEWER_USER  -> dashboard/read-API basic-auth user (default "admin")
  COMMAND_POST_VIEWER_PASS  -> dashboard/read-API basic-auth password (default
                               "changeme" — CHANGE IT; blank disables viewer auth)
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass


def database_url() -> str | None:
    return os.environ.get("DATABASE_URL")


# --------------------------------------------------------------------------- #
# Trust / RBAC. Prefer the trust file (mTLS deployment); else the env vars.
# --------------------------------------------------------------------------- #
def _load_trust_env() -> tuple[set[str], dict[str, set[str]]]:
    fps = {
        fp.strip().lower()
        for fp in os.environ.get("COMMAND_POST_TRUSTED_FPS", "").split(",")
        if fp.strip()
    }
    rbac: dict[str, set[str]] = {}
    for entry in os.environ.get("COMMAND_POST_RBAC", "").split(","):
        entry = entry.strip()
        if not entry or ":" not in entry:
            continue
        op, _, engs = entry.partition(":")
        rbac[op.strip()] = {e.strip() for e in engs.split("|") if e.strip()}
    return fps, rbac


def _load_trust_file(path: str) -> tuple[set[str], dict[str, set[str]]] | None:
    """trust.json schema (cert-init writes it):
      {"operators": {"alice": {"fp": "<sha256-hex>", "engagements": ["eng-1"]}}}
    fp is `step certificate fingerprint <op>.crt` (sha256 of DER), matched lower-hex
    against the fingerprint mtls.py derives from the peer PEM. None if absent."""
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    fps: set[str] = set()
    rbac: dict[str, set[str]] = {}
    for op, info in (doc.get("operators") or {}).items():
        fp = (info.get("fp") or "").strip().lower()
        if fp:
            fps.add(fp)
        rbac[op] = {e for e in (info.get("engagements") or []) if e}
    return fps, rbac


def resolve_trust() -> tuple[set[str], dict[str, set[str]]]:
    path = os.environ.get("COMMAND_POST_TRUST_FILE", "/certs/trust.json")
    from_file = _load_trust_file(path)
    return from_file if from_file is not None else _load_trust_env()


def resolve_operators() -> list[tuple[str, str, set[str]]] | None:
    """Structured operator roster (operator_id, fingerprint, engagements) from
    trust.json — used to BOOTSTRAP the DB trust store on first boot so a Postgres
    deployment keeps working after cert-init writes trust.json. Fingerprints are
    lower-cased to match mtls.py. Returns None when there is no trust file (the
    env-only path, which loses the fp<->operator mapping and cannot seed a DB)."""
    path = os.environ.get("COMMAND_POST_TRUST_FILE", "/certs/trust.json")
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    roster: list[tuple[str, str, set[str]]] = []
    for op, info in (doc.get("operators") or {}).items():
        fp = (info.get("fp") or "").strip().lower()
        if not op or not fp:
            continue
        engs = {e for e in (info.get("engagements") or []) if e}
        roster.append((op, fp, engs))
    return roster


# --------------------------------------------------------------------------- #
# Viewer (dashboard + read API) HTTP Basic auth.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ViewerAuth:
    user: str
    password: str

    @property
    def enabled(self) -> bool:
        # A blank password disables viewer auth (explicit opt-out for local dev).
        return bool(self.password)


def viewer_auth() -> ViewerAuth:
    # Default password BLANK => viewer disabled => the read surface falls back to the lead
    # credential (single-account deploy). An optional read-only viewer cred is opt-IN: set
    # COMMAND_POST_VIEWER_PASS to enable it. (Never defaults to a guessable 'changeme'.)
    return ViewerAuth(
        user=os.environ.get("COMMAND_POST_VIEWER_USER", "admin"),
        password=os.environ.get("COMMAND_POST_VIEWER_PASS", ""),
    )


# --------------------------------------------------------------------------- #
# CSR-signer sidecar. /v1/enroll forwards CSRs here; the CA credential lives only
# on that internal service, never on this internet-facing process.
# --------------------------------------------------------------------------- #
def proxy_secret() -> str:
    """Shared secret nginx injects (X-CP-Proxy-Auth) to prove a request arrived over
    the verified mTLS path, not straight at the app's plain-HTTP :8000 door. When set,
    the app trusts forwarded client-cert identity headers ONLY on requests carrying it
    — closing operator impersonation by anyone who can reach :8000 directly and forge
    X-SSL-Client-* headers. Blank (tests / no-proxy dev) preserves the legacy behavior;
    production MUST set it (and nginx must inject the same value)."""
    return os.environ.get("COMMAND_POST_PROXY_SECRET", "")


def signer_url() -> str:
    return os.environ.get("COMMAND_POST_SIGNER_URL", "http://signer:9001")


def signer_token() -> str:
    return os.environ.get("COMMAND_POST_SIGNER_TOKEN", "")


# --------------------------------------------------------------------------- #
# Named lead accounts. An initial lead is bootstrapped from env on first boot so a
# fresh deployment has someone who can create operators; more leads are added via
# the admin API later. A blank password disables the bootstrap (no default lead).
# --------------------------------------------------------------------------- #
def lead_bootstrap() -> tuple[str, str]:
    return (
        os.environ.get("COMMAND_POST_LEAD_USER", "lead"),
        os.environ.get("COMMAND_POST_LEAD_PASS", ""),
    )


# --------------------------------------------------------------------------- #
# Fail-closed secret hygiene. The compose ships weak dev defaults so `up` works
# out of the box; in production those must never survive. COMMAND_POST_ENV=production
# turns the defaults into a hard boot error instead of a silent internet-facing hole.
# --------------------------------------------------------------------------- #
_INSECURE_DEFAULTS = {
    "COMMAND_POST_PROXY_SECRET": {"", "changeit-proxy-dev-only"},
    "COMMAND_POST_LEAD_PASS": {"", "changeit-lead-dev-only"},
    "COMMAND_POST_SIGNER_TOKEN": {"", "changeit-signer-dev-only"},
    # Viewer cred removed — the lead account is the only account (dashboard + read + admin).
}


def production_mode() -> bool:
    return os.environ.get("COMMAND_POST_ENV", "development").strip().lower() == "production"


def insecure_config_problems() -> list[str]:
    """Env names of app secrets still at a blank or known dev-default value.
    Empty list means every app secret has been set to a non-default."""
    return sorted(var for var, weak in _INSECURE_DEFAULTS.items()
                  if os.environ.get(var, "") in weak)


def assert_secure_config() -> None:
    """In production, refuse to boot while any app secret is blank or a known dev
    default — fail closed rather than run internet-facing with a guessable credential.
    A no-op outside production (the caller may still log a warning)."""
    if production_mode():
        bad = insecure_config_problems()
        if bad:
            raise RuntimeError(
                "COMMAND_POST_ENV=production but these secrets are blank or a known dev "
                "default: " + ", ".join(bad) + ". Set each to a strong per-deploy value.")
