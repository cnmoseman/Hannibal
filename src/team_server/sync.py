"""Sync this Hannibal client's findings + command log up to the remote Command Post.

Reads THIS instance's own data via the existing stores (findings_store, audit_trail),
maps it to the Command Post wire form, and pushes over mTLS in idempotent batches.
Persists a per-engagement last-result row (ts_sync_state) so the UI can show status.
This instance is a CLIENT — it never hosts a hub or manages the roster.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from src import findings_store
from src.config import CommandPostConfig
from src.database import get_conn
from src.findings_store import _fp
from src.safeguards import audit_trail
from src.team_server.client import PushClient, PushError

BATCH = 500

# Local finding-row keys folded into the CP `data` blob — everything the wire form
# doesn't carry as a top-level field, so the operator's enrichment reaches the CP.
_DATA_KEYS = ("endpoint", "category", "description", "remediation", "evidence",
              "command", "cvss", "epss", "cve_ids", "cwe", "refs",
              "attack_technique_id", "exploitable", "verified", "first_seen",
              "created_at")


@dataclass
class SyncResult:
    read: int = 0
    pushed: int = 0
    replayed: int = 0
    commands: int = 0
    delta: dict = field(default_factory=lambda: {"new": 0, "updated": 0, "operators_added": 0})
    ok: bool = False
    message: str = ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _config_problem(cfg: CommandPostConfig) -> str | None:
    """Return a specific, actionable message for an incomplete config, else None."""
    missing = [name for name, val in (
        ("base URL", cfg.base_url), ("operator id", cfg.operator_id),
        ("client cert", cfg.client_cert), ("client key", cfg.client_key),
    ) if not val]
    if missing:
        return "Command Post connection is missing: " + ", ".join(missing) + "."
    # Verifying the CP's server cert against the system trust store never works for a
    # team step-ca — the Team CA path is required unless verification is off (lab only).
    if cfg.verify_tls and not cfg.ca_cert:
        return "Set the Team CA path (or turn Verify TLS off for a trusted lab)."
    return None


def _finding_to_wire(row: dict, engagement_id: str, operator_id: str,
                     tech_by_asset: dict[str, list[str]] | None = None) -> dict:
    # Real findings carry the app's fingerprint (pass through verbatim). For a rare
    # NULL-fp row, synthesize with the APP's own _fp (same strip/lower + hash) so the
    # fingerprint matches what every operator's Hannibal computes → CP dedup holds.
    fp = row.get("fingerprint") or _fp(
        engagement_id, row.get("source") or "", row.get("asset") or "", row.get("title") or "")
    data = {k: row.get(k) for k in _DATA_KEYS if row.get(k) is not None}
    # Fold in the asset's technology stack (funnel fingerprinter) so the CP asset grid
    # can show + filter each host's tech (wordpress, apache, …). Host-keyed match on the
    # finding's asset; absent tech just omits the field.
    if tech_by_asset:
        tech = tech_by_asset.get((row.get("asset") or "").strip().lower())
        if tech:
            data["tech"] = tech
    return {
        "engagement_id": engagement_id,
        "fingerprint": fp,
        "source": row.get("source") or "",
        "severity": row.get("severity") or "info",
        "title": row.get("title") or "",
        "asset": row.get("asset") or "",
        "operator_id": operator_id,
        # last_seen is folded into the CP idempotency key (wire.idempotency_key), so it
        # MUST be stable across syncs of an unchanged finding. A real timestamp (last_seen
        # or created_at) is stable; a synthesized fallback must be a FIXED value — never
        # a per-sync _now(), which would mint a fresh key every push and make the CP
        # re-merge the same finding forever (delta[updated]++ + a new event row each time).
        # Empty string matches what the CP substitutes its own _now() for on display,
        # while keeping the key deterministic (and matches the operator-agent prototype).
        "last_seen": row.get("last_seen") or row.get("created_at") or "",
        "data": data,
    }


def _command_to_wire(row: dict) -> dict:
    return {
        "ts": row.get("timestamp") or "",
        "agent_name": row.get("agent_name") or "",
        "command": row.get("command") or "",
        "target": row.get("target") or "",
        "exit_code": row.get("exit_code"),
        "blocked": row.get("event_type") == "blocked",
    }


def _tech_by_asset(engagement_id: str) -> dict[str, list[str]]:
    """Map host -> detected technologies from the active-recon funnel nodes, so a push
    carries each asset's stack for the CP asset grid. Host-keyed and lower-cased to
    match a finding's `asset`. Best-effort: any DB/JSON error yields {} and the push
    proceeds without tech — enrichment must never break the sync."""
    out: dict[str, list[str]] = {}
    try:
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT value, data_json FROM active_funnel_nodes WHERE engagement_id=?",
                (engagement_id,)).fetchall()
    except Exception:
        return out
    for row in rows:
        value = (row["value"] or "").strip().lower()
        if not value:
            continue
        try:
            data = json.loads(row["data_json"] or "{}")
        except (ValueError, TypeError):
            continue
        techs = data.get("technologies") or data.get("tech") or []
        if isinstance(techs, str):
            techs = [techs]
        clean = [str(t).strip() for t in techs if str(t).strip()]
        if clean:
            out[value] = clean
    return out


def _chunk(items: list, n: int):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _client_for(cfg: CommandPostConfig) -> PushClient:
    return PushClient(cfg.base_url, client_cert=cfg.client_cert,
                      client_key=cfg.client_key, ca_cert=cfg.ca_cert,
                      verify_tls=cfg.verify_tls)


def test_connection(cfg: CommandPostConfig) -> dict:
    """Probe the CP's /healthz over mTLS. Returns the healthz payload. Raises
    PushError (friendly message) if the config is incomplete or the probe fails."""
    problem = _config_problem(cfg)
    if problem:
        raise PushError(problem)
    with _client_for(cfg) as client:
        return client.healthz()


def fetch_assignments(cfg: CommandPostConfig,
                      engagement_id: str | None = None) -> list[dict]:
    """Pull this operator's OWN assignments from the CP over mTLS."""
    problem = _config_problem(cfg)
    if problem:
        raise PushError(problem)
    with _client_for(cfg) as client:
        return client.pull_assignments(engagement_id)


def set_assignment_status(cfg: CommandPostConfig, assignment_id: int,
                          status: str) -> dict:
    """Advance one of this operator's assignments (assigned|in_progress|done)."""
    problem = _config_problem(cfg)
    if problem:
        raise PushError(problem)
    with _client_for(cfg) as client:
        return client.set_assignment_status(assignment_id, status)


def fetch_deconfliction(cfg: CommandPostConfig,
                        engagement_id: str | None = None) -> list[dict]:
    """Pull the team deconfliction map (all operators, collisions flagged) for an
    engagement this operator is enrolled in, from the CP over mTLS."""
    problem = _config_problem(cfg)
    if problem:
        raise PushError(problem)
    with _client_for(cfg) as client:
        return client.pull_deconfliction(engagement_id)


def run_once(cfg: CommandPostConfig, engagement_id: str) -> SyncResult:
    """Push this engagement's findings + command log to the CP, persist the result to
    ts_sync_state, and return it. Never raises — every failure (config, DB read, or a
    push error) lands in SyncResult.ok/message so the route returns a clean payload."""
    res = SyncResult()
    problem = _config_problem(cfg)
    if problem:
        res.message = problem
        _save(engagement_id, res)
        return res

    findings_pushed = False
    try:
        # Inside the try: a locked/corrupt DB or a bad row must land in the result,
        # not raise a 500 (the route/UI contract is "never raises").
        rows = findings_store.list_findings(engagement_id)
        tech_map = _tech_by_asset(engagement_id)   # host -> tech[], built once per sync
        wire = [_finding_to_wire(r, engagement_id, cfg.operator_id, tech_map) for r in rows]
        res.read = len(wire)

        with _client_for(cfg) as client:
            for batch in _chunk(wire, BATCH):
                r = client.push(cfg.operator_id, engagement_id, batch)
                if r["replayed"]:
                    res.replayed += r["count"]
                    continue
                res.pushed += r["count"]
                for k in res.delta:
                    res.delta[k] += int(r["delta"].get(k, 0))
            findings_pushed = True   # all finding batches accepted by the CP

            # Command log: executed + blocked attempts (so the `blocked` flag is live
            # and the CP sees rejected commands). A failure HERE must not erase the
            # already-accepted findings — report it as a partial success.
            cmds = [_command_to_wire(c) for c in audit_trail.get_audit_log(
                engagement_id, limit=1000, event_types=["executed", "blocked"])]
            res.commands = client.push_activity(cfg.operator_id, engagement_id, cmds)

        res.ok = True
        res.message = (f"Pushed {res.pushed} findings "
                       f"({res.delta['new']} new, {res.delta['updated']} updated)"
                       f"{f', {res.replayed} already current' if res.replayed else ''}, "
                       f"{res.commands} commands.")
    except PushError as e:
        if findings_pushed:
            # Findings landed; only the command-log push failed. Keep ok=True.
            res.ok = True
            res.message = (f"Pushed {res.pushed} findings "
                           f"({res.delta['new']} new, {res.delta['updated']} updated); "
                           f"command log push failed: {e}")
        else:
            res.ok = False
            res.message = str(e)
    except Exception as e:  # DB read / mapping error → clean result, not a 500
        res.ok = False
        res.message = f"Sync failed while reading local findings: {e}"
    _save(engagement_id, res)
    return res


# ── sync-state persistence (ts_sync_state) ───────────────────────────────────

def _save(engagement_id: str, res: SyncResult) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO ts_sync_state"
            " (engagement_id, last_push_at, read, pushed, replayed, delta_json, ok, message)"
            " VALUES (?,?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id) DO UPDATE SET"
            "  last_push_at=excluded.last_push_at, read=excluded.read,"
            "  pushed=excluded.pushed, replayed=excluded.replayed,"
            "  delta_json=excluded.delta_json, ok=excluded.ok, message=excluded.message",
            (engagement_id, _now(), res.read, res.pushed, res.replayed,
             json.dumps(res.delta), 1 if res.ok else 0, res.message),
        )


def get_status(engagement_id: str) -> dict | None:
    """Last persisted sync result for an engagement, or None if never synced."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM ts_sync_state WHERE engagement_id=?", (engagement_id,),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["ok"] = bool(d["ok"])
        d["delta"] = json.loads(d.pop("delta_json", "{}") or "{}")
        return d


def result_payload(res: SyncResult) -> dict:
    """SyncResult → JSON-safe dict for the route response."""
    return asdict(res)
