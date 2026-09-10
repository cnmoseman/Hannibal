"""Team Server CLIENT API.

This Hannibal is a client of a remote Command Post: it pushes its own findings and
command log up over mTLS. These routes configure that connection and trigger a push.
They do NOT host a hub or manage a roster — enrollment/revocation live on the Command
Post (a separate service).

These are the operator's OWN local actions, and they're sensitive: the config holds
cert paths + operator id and the push exfiltrates findings + the command log. The app
can bind 0.0.0.0 (its default), so every route is gated to a loopback peer via
`_require_local` — the operator drives their client from localhost; a LAN peer gets
403 and cannot read the config, repoint the Command Post URL, or trigger a push.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
import time
from pathlib import Path

import yaml
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from src import team_findings_store
from src.config import get_config
from src.team_server import sync
from src.team_server.client import PushError
from src.team_server.enroll import JoinError, join_command_post

router = APIRouter(prefix="/api/team-server", tags=["team-server"])

_CONFIG_PATH = Path("config.yaml")
# Where join writes the enrolled operator's key/cert/CA. Beside config.yaml.
_CERT_DIR = Path("command_post_certs")
# Operator-id shape mirrors the Command Post's: safe charset, also filename-safe
# (no path separators) so it can name the on-disk key/cert files.
_OPERATOR_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _require_local(request: Request) -> None:
    """Restrict a route to a loopback peer (127.0.0.1 / ::1 / ::ffff:127.*). The
    operator opens their console on localhost; a remote peer is rejected. Fails
    closed on missing/garbage peer info. (No reverse proxy sits in front; if one is
    added it must not forward these paths.)"""
    peer = request.client.host if request.client else ""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        raise HTTPException(403, "Restricted to this host (open Hannibal on localhost)")
    base = getattr(addr, "ipv4_mapped", None) or addr  # ipv4_mapped is IPv6-only
    if not base.is_loopback:
        raise HTTPException(403, "Restricted to this host (open Hannibal on localhost)")


LocalOnly = Depends(_require_local)


# ── connection config ────────────────────────────────────────────────────────

class CommandPostSettings(BaseModel):
    enabled: bool = False
    base_url: str = ""
    operator_id: str = ""
    client_cert: str = ""
    client_key: str = ""
    ca_cert: str = ""
    verify_tls: bool = True
    ca_fingerprint: str = ""   # SHA-256 of the pinned team CA; display-only, verify out-of-band
    auto_sync: bool = True     # background loop auto push+pull on a timer (no manual button)
    auto_sync_interval_seconds: int = 60
    # SERVER-TRUTH: whether auto-sync is actually running — the config toggle AND NOT the env
    # kill-switch (HANNIBAL_DISABLE_TEAM_SYNC). The UI keys off THIS (not auto_sync) so a
    # hard-off loop shows the manual buttons instead of a lying "auto-syncing" indicator.
    auto_sync_active: bool = True


class CommandPostSettingsUpdate(BaseModel):
    # Post-enrol tweaks only. Identity + cert paths are set by /join (from a token) and
    # the CA by /config/ca (validated PEM) — never repointed through a raw PATCH, so a
    # local caller can't swap in an arbitrary cert/key path or an unvalidated operator id.
    # auto_sync + interval ARE tweakable here (they gate the background loop, not identity).
    enabled: bool | None = None
    verify_tls: bool | None = None
    auto_sync: bool | None = None
    auto_sync_interval_seconds: int | None = None


def _ca_fingerprint(ca_path: str) -> str:
    """SHA-256 fingerprint of the pinned team CA (first cert in the PEM), formatted like
    'SHA256:AB:CD:...'. Display-only, so an operator can verify the CA out-of-band against a
    value their lead shares. Best-effort: a missing/unreadable/garbage file yields ''."""
    if not ca_path:
        return ""
    try:
        pem = Path(ca_path).read_text(encoding="utf-8")
        m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
        if not m:
            return ""
        der = base64.b64decode("".join(m.group(1).split()))
        h = hashlib.sha256(der).hexdigest().upper()
        return "SHA256:" + ":".join(h[i:i + 2] for i in range(0, len(h), 2))
    except Exception:
        return ""


def _pem_has_cert(pem: str) -> bool:
    """True only if `pem` carries a base64-decodable CERTIFICATE block whose DER begins
    with an ASN.1 SEQUENCE (0x30) — a plausible X.509 cert, not just the right header
    wrapped around garbage. Mirrors what _ca_fingerprint decodes, so anything that passes
    here is a CA the console can also fingerprint. Guards /config/ca from pinning a broken
    file that would force verify on and then fail every TLS handshake."""
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not m:
        return False
    try:
        der = base64.b64decode("".join(m.group(1).split()), validate=True)
    except Exception:
        return False
    return len(der) >= 1 and der[0] == 0x30


def _current() -> CommandPostSettings:
    cp = get_config().command_post
    from src.team_server.autosync import autosync_disabled
    return CommandPostSettings(
        enabled=cp.enabled, base_url=cp.base_url, operator_id=cp.operator_id,
        client_cert=cp.client_cert, client_key=cp.client_key, ca_cert=cp.ca_cert,
        verify_tls=cp.verify_tls, ca_fingerprint=_ca_fingerprint(cp.ca_cert),
        auto_sync=cp.auto_sync, auto_sync_interval_seconds=cp.auto_sync_interval_seconds,
        auto_sync_active=bool(cp.auto_sync) and not autosync_disabled(),
    )


@router.get("/config", response_model=CommandPostSettings, dependencies=[LocalOnly])
def get_cp_config() -> CommandPostSettings:
    return _current()


def _persist_cp(updates: dict) -> None:
    """Merge updates into config.yaml's command_post section (atomic tmp+replace)."""
    if not _CONFIG_PATH.exists():
        raise HTTPException(500, "config.yaml not found")
    with open(_CONFIG_PATH, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    section = dict(raw.get("command_post") or {})
    for k, v in updates.items():
        section[k] = v.strip() if isinstance(v, str) else v
    raw["command_post"] = section

    tmp = _CONFIG_PATH.with_suffix(".yaml.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        yaml.safe_dump(raw, f, sort_keys=False, default_flow_style=False)
    tmp.replace(_CONFIG_PATH)


@router.patch("/config", response_model=CommandPostSettings, dependencies=[LocalOnly])
def update_cp_config(payload: CommandPostSettingsUpdate) -> CommandPostSettings:
    updates = payload.model_dump(exclude_none=True)
    if not updates:
        return _current()
    _persist_cp(updates)
    return _current()


class CaRotateRequest(BaseModel):
    ca_cert: str   # replacement team CA, PEM text (not a path)


@router.post("/config/ca", response_model=CommandPostSettings, dependencies=[LocalOnly])
def rotate_ca(payload: CaRotateRequest) -> CommandPostSettings:
    """Replace the pinned team CA after enrollment, WITHOUT a new join token — for when
    the lead rotates the team CA. Takes PEM text, writes it beside the operator's cert
    (same path join uses), repoints config, and forces verification on (a pasted CA
    that isn't checked is pointless). Requires an existing enrollment to name the file."""
    pem = (payload.ca_cert or "").strip()
    if not _pem_has_cert(pem):
        raise HTTPException(400, "ca_cert must be a valid PEM certificate")
    op = get_config().command_post.operator_id
    if not _OPERATOR_ID_RE.match(op or ""):
        raise HTTPException(400, "not enrolled yet — join a Command Post first")
    _CERT_DIR.mkdir(parents=True, exist_ok=True)
    ca_path = _CERT_DIR / f"{op}-ca.crt"
    ca_path.write_text(pem, encoding="utf-8")
    _persist_cp({"ca_cert": str(ca_path), "verify_tls": True})
    return _current()


# ── join a Command Post (self-enrollment) ─────────────────────────────────────

class JoinRequest(BaseModel):
    base_url: str
    operator_id: str
    token: str
    ca_cert: str = ""        # team CA PEM from the lead (verifies the CP's TLS)
    verify_tls: bool = True


@router.post("/join", response_model=CommandPostSettings, dependencies=[LocalOnly])
def join(req: JoinRequest) -> CommandPostSettings:
    """Redeem a one-time join token: build a CN-only CSR locally, enroll at the
    Command Post's /v1/enroll, persist the returned key/cert/CA, and point the
    client config at them. The private key is generated here and never leaves."""
    if not req.base_url or not req.token:
        raise HTTPException(400, "base_url and token are required")
    if not _OPERATOR_ID_RE.match(req.operator_id or ""):
        raise HTTPException(400, "operator_id must be 1-64 chars of [A-Za-z0-9._-]")

    try:
        result = join_command_post(
            req.base_url, req.operator_id, req.token,
            ca_pem=(req.ca_cert or None), verify_tls=req.verify_tls)
    except JoinError as e:
        raise HTTPException(400, str(e))

    # SECURITY: name files from the VALIDATED request id, never the CP-supplied
    # result.operator_id (a hostile/MITM'd CP could return "../.." for an arbitrary
    # file write). A CP that echoes a different id is misbehaving -> refuse.
    if result.operator_id and result.operator_id != req.operator_id:
        raise HTTPException(400, "Command Post returned a different operator id")
    op = req.operator_id

    _CERT_DIR.mkdir(parents=True, exist_ok=True)
    key_path = _CERT_DIR / f"{op}.key"
    cert_path = _CERT_DIR / f"{op}.crt"
    ca_path = _CERT_DIR / f"{op}-ca.crt"
    # Create the private key 0600 from the start — no world-readable window.
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(result.key_pem)
    cert_path.write_text(result.cert_pem, encoding="utf-8")
    if result.ca_pem:
        ca_path.write_text(result.ca_pem, encoding="utf-8")

    # If we have a CA to check against, verification MUST stay on for future pushes,
    # or a pasted CA would be silently ignored (client.py disables verify when
    # verify_tls is False). Only allow unverified when there is genuinely no CA.
    stored_verify = True if result.ca_pem else req.verify_tls

    _persist_cp({
        "enabled": True,
        "base_url": req.base_url.rstrip("/"),
        "operator_id": op,
        "client_cert": str(cert_path),
        "client_key": str(key_path),
        "ca_cert": str(ca_path) if result.ca_pem else "",
        "verify_tls": stored_verify,
    })
    return _current()


# ── test + push ──────────────────────────────────────────────────────────────

@router.post("/test", dependencies=[LocalOnly])
def test_connection() -> dict:
    """Exercise the Command Post's trust of this operator's cert via GET /v1/whoami over mTLS.
    Unlike a bare /healthz probe this FAILS for a CA-signed-but-untrusted or unenrolled cert —
    surfacing the resolved operator_id + enrollments on success, or the rejection detail on
    failure. sync.test_connection never raises (returns a status dict)."""
    res = sync.test_connection(get_config().command_post)
    if res.get("status") == "ok":
        return {"reachable": True, "operator_id": res.get("operator_id", ""),
                "enrollments": res.get("enrollments", [])}
    return {"reachable": False, "error": res.get("detail", "")}


# Short-TTL cache for the lead's per-engagement policy. /status is polled by the Team panel, and
# each miss is a blocking mTLS round-trip to the CP — so cache the policy (the expensive part) for
# a few seconds; an unreachable/slow CP then stalls at most one poll per window, not every poll. A
# lead policy change reflects within the TTL; the LOCAL default is recomputed fresh every call so a
# local auto_sync toggle is immediate. The auto-sync loop fetches its own fresh policy each sweep,
# so behaviour (not just the status display) is never driven by this cache.
_POLICY_TTL_SECS = 15.0
_policy_cache: dict[tuple[str, str], tuple[float, dict]] = {}


def _cached_policy(cp, engagement_id: str) -> dict:
    # Key by the CP's base_url too, so reconfiguring the Command Post (or re-minting to a different
    # endpoint) can't serve a stale policy from the previous CP — a new endpoint is a cache miss.
    key = (getattr(cp, "base_url", "") or "", engagement_id)
    now = time.monotonic()
    hit = _policy_cache.get(key)
    if hit and now - hit[0] < _POLICY_TTL_SECS:
        return hit[1]
    try:
        pol = sync.fetch_engagement_policy(cp, engagement_id)
    except Exception:
        pol = {}
    if not isinstance(pol, dict):
        pol = {}
    _policy_cache[key] = (now, pol)
    return pol


def _effective_sync_mode(cp, engagement_id: str) -> tuple[str, str]:
    """The engagement's effective sync mode + its source for the /status payload. LEAD WINS: a
    lead-SET CP policy (non-empty set_by) is authoritative -> ('<mode>', 'lead'); otherwise the
    operator's local auto_sync default applies -> ('auto'|'manual', 'local'). Best-effort: the
    policy fetch is cached (never raises), and any surprise falls back to the local default so
    /status never 500s on an unreachable/older CP."""
    local = "auto" if getattr(cp, "auto_sync", True) else "manual"
    pol = _cached_policy(cp, engagement_id)
    set_by = pol.get("set_by") or ""
    mode = pol.get("mode")
    if set_by and mode in ("auto", "manual"):
        return mode, "lead"
    return local, "local"


class PushRequest(BaseModel):
    engagement_id: str


@router.post("/push", dependencies=[LocalOnly])
def push(req: PushRequest) -> dict:
    """Push this engagement's findings + executed-command log to the Command Post."""
    if not req.engagement_id:
        raise HTTPException(400, "engagement_id is required")
    res = sync.run_once(get_config().command_post, req.engagement_id)
    return sync.result_payload(res)


@router.get("/status", dependencies=[LocalOnly])
def status(engagement_id: str) -> dict:
    """Last persisted sync result for an engagement (null if never synced), plus the effective
    per-engagement sync mode so the UI can show whether auto-sync applies here and why."""
    mode, source = _effective_sync_mode(get_config().command_post, engagement_id)
    return {"engagement_id": engagement_id, "sync": sync.get_status(engagement_id),
            "sync_mode": mode, "sync_mode_source": source}


# ── assignments (lead directs -> this operator pulls) ─────────────────────────

@router.get("/assignments", dependencies=[LocalOnly])
def assignments(engagement_id: str | None = None) -> dict:
    """This operator's assignments, pulled from the Command Post over mTLS."""
    try:
        items = sync.fetch_assignments(get_config().command_post, engagement_id)
        return {"assignments": items}
    except PushError as e:
        raise HTTPException(400, str(e))


class AssignmentStatusUpdate(BaseModel):
    status: str


@router.patch("/assignments/{assignment_id}", dependencies=[LocalOnly])
def update_assignment(assignment_id: int, payload: AssignmentStatusUpdate) -> dict:
    """Advance/reopen one of this operator's assignments (in_progress|done).

    The accepted set MUST agree with the Command Post's operator PATCH
    /v1/assignments/{id}, which only takes {in_progress, done}: "assigned" is the
    lead's create state, never something an operator sets. Reject "assigned" here
    with a clear 400 so the operator surface is consistent end to end, instead of
    passing it through only to have the CP reject it with a confusing 400."""
    if payload.status not in {"in_progress", "done"}:
        raise HTTPException(400, "status must be in_progress or done")
    try:
        return sync.set_assignment_status(get_config().command_post, assignment_id, payload.status)
    except PushError as e:
        raise HTTPException(400, str(e))


@router.get("/deconfliction", dependencies=[LocalOnly])
def deconfliction(engagement_id: str | None = None) -> dict:
    """The team deconfliction map for an engagement: who is on what across ALL
    operators, collisions flagged, pulled from the Command Post over mTLS. Read-only —
    it lets this operator see who else is on a target and avoid double-working it."""
    try:
        targets = sync.fetch_deconfliction(get_config().command_post, engagement_id)
        return {"targets": targets}
    except PushError as e:
        raise HTTPException(400, str(e))


# ── team findings (bidirectional sync: pull teammates' findings DOWN) ──────────

class PullFindingsRequest(BaseModel):
    engagement_id: str


@router.post("/pull-findings", dependencies=[LocalOnly])
def pull_findings(req: PullFindingsRequest) -> dict:
    """Pull the team's merged findings for an engagement from the Command Post over mTLS and
    refresh the local READ-ONLY mirror, so this operator can see what teammates found. The pull
    driver never raises — a config/transport/DB problem comes back as ok=false + message, not a
    500. Mirror of POST /push (the up direction)."""
    if not req.engagement_id:
        raise HTTPException(400, "engagement_id is required")
    res = sync.pull_team_findings(get_config().command_post, req.engagement_id)
    return sync.pull_result_payload(res)


@router.get("/team-findings", dependencies=[LocalOnly])
def team_findings(engagement_id: str, include_withdrawn: bool = False) -> dict:
    """The locally-mirrored teammate findings for an engagement (read-only; call /pull-findings
    to refresh from the Command Post). Withdrawn rows are hidden unless include_withdrawn=true."""
    if not engagement_id:
        raise HTTPException(400, "engagement_id is required")
    return {"findings": team_findings_store.list_team_findings(
        engagement_id, include_withdrawn=include_withdrawn)}


@router.get("/pull-status", dependencies=[LocalOnly])
def pull_status(engagement_id: str) -> dict:
    """Last persisted team-findings pull result for an engagement (null if never pulled)."""
    return {"engagement_id": engagement_id, "pull": sync.get_pull_status(engagement_id)}
