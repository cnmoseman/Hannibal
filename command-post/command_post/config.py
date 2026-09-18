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
  COMMAND_POST_MIRROR_ENABLED -> "1"/"true" to force the off-box audit mirror on
  COMMAND_POST_MIRROR_BACKEND -> "local" | "s3"  (default: s3 if a bucket is set, else local)
  COMMAND_POST_MIRROR_DIR     -> local WORM sink dir (backend=local); setting it enables the mirror
  COMMAND_POST_MIRROR_SPOOL_DIR -> durable spool dir (default: <mirror-dir>-spool, or a fixed path)
  COMMAND_POST_MIRROR_BUCKET  -> S3 bucket (backend=s3); setting it enables the mirror

  Backend PRECEDENCE when COMMAND_POST_MIRROR_BACKEND is unset: a configured BUCKET wins
  (backend=s3) even if a DIR is also set — the DIR is ignored and a warning is logged. Set
  COMMAND_POST_MIRROR_BACKEND explicitly to silence it. In production the local WORM sink is
  REFUSED (it is on-box, no tamper resistance): backend=s3 with an Object-Lock bucket is required.
  COMMAND_POST_MIRROR_PREFIX  -> key prefix inside the bucket (default "audit-mirror/")
  COMMAND_POST_MIRROR_REGION  -> AWS region for the S3 client (default: boto3/instance default)
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass

_log = logging.getLogger(__name__)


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
# Off-box audit mirror. Replicates BOTH hash chains (management + per-operator) to an
# append-only sink the box cannot rewrite, so reconciliation catches a wholesale
# rewrite (G1) or a tail truncation (G2) the keyless chain alone cannot. Default OFF:
# an unconfigured deployment (and every test that does not set these) is unaffected.
# --------------------------------------------------------------------------- #
def _truthy(v: str) -> bool:
    return v.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class MirrorConfig:
    enabled: bool
    backend: str        # "local" | "s3"
    spool_dir: str      # durable append-only spool (rewritten on flush; NOT the WORM store)
    local_dir: str      # filesystem WORM root (backend=local)
    bucket: str         # S3 bucket (backend=s3)
    prefix: str         # S3 key prefix
    region: str         # S3 region ("" = boto3/instance default)


def mirror_config() -> MirrorConfig:
    """Assemble the mirror config from COMMAND_POST_MIRROR_* env. The mirror turns ON
    when explicitly enabled OR when a local dir / S3 bucket is configured (mirrors the
    ViewerAuth.enabled = bool(password) idiom: configured == on)."""
    local_dir = os.environ.get("COMMAND_POST_MIRROR_DIR", "").strip()
    bucket = os.environ.get("COMMAND_POST_MIRROR_BUCKET", "").strip()
    backend = os.environ.get("COMMAND_POST_MIRROR_BACKEND", "").strip().lower()
    if not backend:
        backend = "s3" if bucket else "local"
        if bucket and local_dir:
            # Ambiguous config: both a bucket and a local dir are set. The bucket wins
            # (off-box beats on-box); name the loser so a mis-set dir isn't silently ignored.
            _log.warning(
                "COMMAND_POST_MIRROR_BUCKET and COMMAND_POST_MIRROR_DIR are both set; "
                "the S3 bucket wins (backend=s3) and COMMAND_POST_MIRROR_DIR is ignored. "
                "Set COMMAND_POST_MIRROR_BACKEND explicitly to silence this.")
    enabled = (_truthy(os.environ.get("COMMAND_POST_MIRROR_ENABLED", ""))
               or bool(local_dir) or bool(bucket))
    spool_dir = os.environ.get("COMMAND_POST_MIRROR_SPOOL_DIR", "").strip()
    if not spool_dir:
        # A sibling of the WORM dir (kept SEPARATE: the spool is rewritten on flush, the
        # WORM store is write-once), or a fixed container path when only S3 is set.
        spool_dir = (local_dir.rstrip("/") + "-spool") if local_dir \
            else "/var/lib/command-post/mirror-spool"
    return MirrorConfig(
        enabled=enabled, backend=backend, spool_dir=spool_dir, local_dir=local_dir,
        bucket=bucket, prefix=os.environ.get("COMMAND_POST_MIRROR_PREFIX", "audit-mirror/"),
        region=os.environ.get("COMMAND_POST_MIRROR_REGION", "").strip(),
    )


def _int_env(name: str, default: int) -> int:
    """Read an int env var, falling back to `default` on unset/blank/garbage (never raises)."""
    try:
        return int((os.environ.get(name, "") or "").strip() or default)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------- #
# Operator presence (ITEM 9). last_seen is server-stamped at the mTLS chokepoints; these tune
# the online/idle window the classifier reads and how often a per-request touch actually writes.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class PresenceConfig:
    online_secs: int    # <= this many seconds since last_seen -> "online"
    idle_secs: int      # <= this -> "idle"; beyond -> "stale"
    write_min_secs: int  # in-process throttle: skip a presence DB write within this window


def presence_config() -> PresenceConfig:
    return PresenceConfig(
        online_secs=_int_env("COMMAND_POST_PRESENCE_ONLINE_SECS", 120),
        idle_secs=_int_env("COMMAND_POST_PRESENCE_IDLE_SECS", 600),
        write_min_secs=_int_env("COMMAND_POST_PRESENCE_WRITE_MIN_SECS", 15),
    )


# --------------------------------------------------------------------------- #
# OPTIONAL server-push notifications (ITEM 9c). Default OFF: a deployment (and every test) that
# sets none of these gets a no-op notifier, so assert_secure_config and the suite are unaffected.
# Enabled == any webhook/Slack URL or an SMTP host+recipient is configured (mirrors the
# ViewerAuth.enabled / MirrorConfig "configured == on" idiom).
# --------------------------------------------------------------------------- #
_NOTIFY_EVENTS_DEFAULT = frozenset(
    {"findings", "kev", "operator_join", "assignment", "coverage"})


@dataclass(frozen=True)
class NotifierConfig:
    webhook_url: str
    slack_url: str
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    smtp_from: str
    smtp_to: str
    events: frozenset

    @property
    def enabled(self) -> bool:
        return bool(self.webhook_url or self.slack_url or (self.smtp_host and self.smtp_to))


def notifier_config() -> NotifierConfig:
    raw = os.environ.get("COMMAND_POST_NOTIFY_EVENTS", "").strip()
    events = frozenset(e.strip().lower() for e in raw.split(",") if e.strip()) \
        or _NOTIFY_EVENTS_DEFAULT
    return NotifierConfig(
        webhook_url=os.environ.get("COMMAND_POST_NOTIFY_WEBHOOK_URL", "").strip(),
        slack_url=os.environ.get("COMMAND_POST_NOTIFY_SLACK_URL", "").strip(),
        smtp_host=os.environ.get("COMMAND_POST_NOTIFY_SMTP_HOST", "").strip(),
        smtp_port=_int_env("COMMAND_POST_NOTIFY_SMTP_PORT", 587),
        smtp_user=os.environ.get("COMMAND_POST_NOTIFY_SMTP_USER", "").strip(),
        smtp_password=os.environ.get("COMMAND_POST_NOTIFY_SMTP_PASSWORD", ""),
        smtp_from=os.environ.get("COMMAND_POST_NOTIFY_SMTP_FROM", "").strip(),
        smtp_to=os.environ.get("COMMAND_POST_NOTIFY_SMTP_TO", "").strip(),
        events=events,
    )


def notify_event_choices() -> tuple[str, ...]:
    """The event keys the dashboard offers as notifier subscriptions (checkbox list). The
    default subscription set, exposed as a stable, sorted tuple so the API and UI agree."""
    return tuple(sorted(_NOTIFY_EVENTS_DEFAULT))


def notifier_config_from_dict(d: dict | None) -> NotifierConfig:
    """Build a NotifierConfig from a stored settings dict (the cp_settings 'notifier' value),
    applying the same defaults as the env reader. Unknown/blank fields fall back to safe empties;
    `events` is coerced to a lowercased set (empty -> the default set); a bad port -> 587. This is
    the ONE place a persisted notifier config is materialized, so the API, the boot resolver, and
    the hot-reload path all agree on the shape."""
    d = d or {}

    def _s(key: str) -> str:
        return str(d.get(key, "") or "").strip()

    # Distinguish "events absent" (never set -> default subscription) from "events present but
    # empty" (the lead explicitly unsubscribed from everything -> honor the empty set, i.e. the
    # notifier stays configured/enabled but delivers nothing). Blanket `or DEFAULT` would silently
    # re-subscribe a lead who unchecked every box.
    if "events" in d:
        raw_events = d.get("events")
        if isinstance(raw_events, (list, tuple, set, frozenset)):
            events = frozenset(str(e).strip().lower() for e in raw_events if str(e).strip())
        elif isinstance(raw_events, str):
            events = frozenset(e.strip().lower() for e in raw_events.split(",") if e.strip())
        else:
            events = frozenset()
    else:
        events = _NOTIFY_EVENTS_DEFAULT

    try:
        port = int(d.get("smtp_port") or 587)
    except (TypeError, ValueError):
        port = 587

    return NotifierConfig(
        webhook_url=_s("webhook_url"),
        slack_url=_s("slack_url"),
        smtp_host=_s("smtp_host"),
        smtp_port=port,
        smtp_user=_s("smtp_user"),
        # Password is NOT stripped — a leading/trailing space can be significant in a credential.
        smtp_password=str(d.get("smtp_password", "") or ""),
        smtp_from=_s("smtp_from"),
        smtp_to=_s("smtp_to"),
        events=events,
    )


# --------------------------------------------------------------------------- #
# Phase-2 trust anchor (H1). The badge re-verify chains each enrolled operator leaf to a
# PINNED step-ca root bundle before trusting its key, so a PutObject-only attacker who
# plants a self-generated identity object cannot forge a green "Signed" verdict.
# --------------------------------------------------------------------------- #
def stepca_roots_path() -> str:
    """Path to the pinned step-ca root/intermediate PEM bundle the badge re-verify chains
    enrolled operator leaves against. Defaults to the root cert-init already drops in the
    container (``/certs/root_ca.crt``). Point it at a bundle containing EVERY CA that
    directly issues operator leaves (the root, plus the issuing intermediate if the
    deployment uses one). Blank disables CA chaining — the mirror then anchors nothing and
    the badge never reads a green "Signed" (fail closed)."""
    return os.environ.get("COMMAND_POST_STEPCA_ROOTS", "/certs/root_ca.crt").strip()


def load_stepca_roots() -> bytes:
    """Read the pinned step-ca roots bundle as PEM bytes, or b'' when the path is unset,
    missing, or unreadable. A missing bundle FAILS CLOSED at re-verify (no mirror-anchored
    key is trusted) rather than falling back to an unchained key."""
    path = stepca_roots_path()
    if not path:
        return b""
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return b""


# --------------------------------------------------------------------------- #
# OPTIONAL at-rest blob encryption. Encrypts two sensitive columns (findings_agg.data
# jsonb + operator_audit.output text) with a Docker-secret DEK read once at boot.
# Default OFF: a deployment (and every test) that sets neither var gets pure pass-through,
# so assert_secure_config and the suite are unaffected. Opt-in requires an EXPLICIT flag
# (=on) AND a readable 32-byte DEK; a missing/bad DEK while the flag is on fails closed at
# boot (dek_client), it never silently writes plaintext. This module exposes only the
# flag + path (a pure env surface); the key BYTES are read in dek_client.py.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class BlobEncryptionConfig:
    enabled: bool       # COMMAND_POST_BLOB_ENCRYPTION on/off (explicit opt-in)
    dek_file: str       # path to the 32-byte DEK secret (Docker secret / 0600 bind-mount)


def blob_encryption_config() -> BlobEncryptionConfig:
    return BlobEncryptionConfig(
        enabled=_truthy(os.environ.get("COMMAND_POST_BLOB_ENCRYPTION", "")),
        dek_file=os.environ.get("COMMAND_POST_DEK_FILE", "/run/secrets/cp_dek").strip(),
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

# The Postgres password reaches THIS process only inside DATABASE_URL — the compose sets no
# standalone POSTGRES_PASSWORD on command-post — so check the secret where it actually is (the
# DSN), not a phantom env var that always reads blank here. The step-ca/CA credential is
# deliberately never given to this internet-facing process (it lives only in the signer sidecar),
# so command-post cannot and must not gate on it; enforcing a strong CA provisioner password
# belongs to the signer/step-ca, not here.
_INSECURE_DB_PASSWORDS = {"", "changeme"}


def _database_url_insecure() -> bool:
    """True when DATABASE_URL is set but embeds a blank or known dev-default password. An unset
    DATABASE_URL (the in-memory store used by tests/dev) is not a DB secret and is ignored."""
    from urllib.parse import urlsplit
    dsn = os.environ.get("DATABASE_URL", "")
    if not dsn:
        return False
    try:
        pw = urlsplit(dsn).password or ""
    except ValueError:
        return False
    return pw in _INSECURE_DB_PASSWORDS


def production_mode() -> bool:
    return os.environ.get("COMMAND_POST_ENV", "development").strip().lower() == "production"


def insecure_config_problems() -> list[str]:
    """Env names of app secrets still at a blank or known dev-default value.
    Empty list means every app secret has been set to a non-default."""
    bad = [var for var, weak in _INSECURE_DEFAULTS.items()
           if os.environ.get(var, "") in weak]
    if _database_url_insecure():
        bad.append("DATABASE_URL (dev-default Postgres password)")
    return sorted(bad)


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
        # Mirror checks. We do NOT force the mirror on in production (that would break an
        # existing deploy), but if it IS on its backend must be genuinely off-box.
        mc = mirror_config()
        if mc.enabled and mc.backend == "local":
            # The local WORM sink lives ON the box: an on-box attacker rewrites it
            # alongside the DB and the spool, so reconciliation would VERIFY a rewritten
            # DB against a rewritten mirror — a false green with nothing off-box. Refuse.
            raise RuntimeError(
                "COMMAND_POST_MIRROR_BACKEND=local selects the on-box WORM filesystem "
                "sink, which provides NO tamper resistance in production (an on-box "
                "attacker rewrites it alongside the database and spool). Require "
                "COMMAND_POST_MIRROR_BACKEND=s3 with an Object-Lock bucket in production.")
        if mc.enabled and mc.backend == "s3" and not mc.bucket:
            raise RuntimeError(
                "COMMAND_POST_MIRROR_BACKEND=s3 but COMMAND_POST_MIRROR_BUCKET is blank. "
                "Set the Object-Lock bucket for the off-box audit mirror.")
        if mc.enabled and not load_stepca_roots():
            # The mirror is on but no step-ca root is pinned, so badge re-verify cannot
            # CA-chain any operator identity: every signed operator degrades to the cautioned
            # "signed_local" (never a green "signed"). Not fatal — the chain/reconcile axis
            # still works — but it silently disables Phase-2 origin proof, so say so loudly.
            _log.warning(
                "off-box mirror is enabled but no step-ca roots are readable at %s "
                "(COMMAND_POST_STEPCA_ROOTS). Badge re-verify cannot CA-chain operator "
                "identities, so signed operators will read 'signed_local' rather than a "
                "green 'signed'. Mount the step-ca root bundle to enable Phase-2 origin proof.",
                stepca_roots_path() or "<unset>")
