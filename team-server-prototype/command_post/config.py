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
    return ViewerAuth(
        user=os.environ.get("COMMAND_POST_VIEWER_USER", "admin"),
        password=os.environ.get("COMMAND_POST_VIEWER_PASS", "changeme"),
    )


# --------------------------------------------------------------------------- #
# CSR-signer sidecar. /v1/enroll forwards CSRs here; the CA credential lives only
# on that internal service, never on this internet-facing process.
# --------------------------------------------------------------------------- #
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
