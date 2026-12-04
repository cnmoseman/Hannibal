"""Local sync loop: read the Hannibal SQLite findings, push data-only to the Command Post.

`read_findings` derives `core.Finding` objects from the SAME `findings` table `src/findings_store.py`
writes — active, non-false-positive, in-scope rows only — stamping the agent's `operator_id` (the
local DB has no operator column; identity comes from the agent's cert/config). `SyncAgent.run_once`
chunks them into idempotent batches, pushes each via `PushClient`, then advances a persisted pull
cursor so the next run resumes where this one stopped.

sqlite3 is imported lazily so importing this module never touches a DB file. The agent is aggregate-
first and one-way: it PUSHES facts up and PULLS the merged log down as an advisory cursor; it never
mutates local Hannibal state.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from core.fingerprint import Finding
from operator_agent.client import PushClient

# Local findings columns we lift into a Finding. `data` carries the rest so the server keeps context
# without the aggregate schema having to grow a column per field. Identity (fingerprint/source) and
# the display fields the Command Post merges (severity/title/asset/last_seen) come first-class.
_SELECT = (
    "SELECT fingerprint, source, severity, title, asset, endpoint, category, "
    "cve_ids, attack_technique_id, cvss, exploitable, created_at, last_seen, data_json "
    "FROM findings "
    "WHERE engagement_id = ? AND active = 1 AND false_positive = 0 AND out_of_scope = 0 "
    "ORDER BY last_seen ASC, id ASC"
)


def _row_data(row) -> dict:
    """Fold the non-identity/context columns into the Finding.data blob so the Command
    Post's metrics can read them: endpoint, category, cve_ids, the MITRE technique,
    CVSS, discovery time, plus whatever the store stashed in data_json (e.g. kev)."""
    data: dict = {}
    raw = row["data_json"]
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                data.update(parsed)
        except (ValueError, TypeError):
            pass  # tolerate malformed local blobs — never let one row abort a sync
    if row["endpoint"]:
        data.setdefault("endpoint", row["endpoint"])
    if row["category"]:
        data.setdefault("category", row["category"])
    if row["cve_ids"]:
        try:
            data.setdefault("cve_ids", json.loads(row["cve_ids"]))
        except (ValueError, TypeError):
            data.setdefault("cve_ids", row["cve_ids"])
    if row["attack_technique_id"]:
        data.setdefault("technique", row["attack_technique_id"])
    if row["cvss"] is not None:
        data.setdefault("cvss", row["cvss"])
    if "exploitable" in row.keys() and row["exploitable"] is not None:  # tri-state triage
        data.setdefault("exploitable", bool(row["exploitable"]))
    if row["created_at"]:
        data.setdefault("created_at", row["created_at"])
    return data


def read_findings(db_path: str, engagement_id: str, operator_id: str, *, conn=None) -> list[Finding]:
    """Active in-scope findings for one engagement as `core.Finding` objects, stamped with this
    agent's operator_id. Pass an open sqlite3 connection as `conn` to reuse one; otherwise a
    read-only connection is opened against `db_path` and closed."""
    import sqlite3  # lazy: importing this module must not require a DB file

    own = conn is None
    if own:
        # read-only URI so the agent can never write local Hannibal state
        uri = f"file:{os.fspath(db_path)}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    try:
        conn.row_factory = sqlite3.Row
        # `exploitable` is a newer Hannibal column — tolerate an un-migrated DB so an
        # older instance still syncs (the finding just has no exploitability mark).
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        sql = _SELECT if "exploitable" in cols else _SELECT.replace("exploitable, ", "")
        rows = conn.execute(sql, (engagement_id,)).fetchall()
    finally:
        if own:
            conn.close()

    from core.fingerprint import compute_fingerprint

    out: list[Finding] = []
    for r in rows:
        # Real Hannibal rows can carry a NULL fingerprint (e.g. manual findings in
        # the demo seed). The Command Post keys dedup/merge on a non-empty
        # fingerprint, so synthesize a stable one from identity fields — normalized
        # (strip+lower) to match findings_store._fp — a row without one still
        # reconciles instead of being dropped or rejected (server 400s empty fps).
        fp = (r["fingerprint"] or "").strip()
        if not fp:
            # Normalize EVERY identity part (incl. engagement_id) to fully mirror
            # findings_store._fp, so the synthesized fp reconciles across operators.
            fp = compute_fingerprint(
                (engagement_id or "").strip().lower(),
                (r["source"] or "manual").strip().lower(),
                (r["asset"] or "").strip().lower(),
                (r["title"] or "").strip().lower())
        out.append(Finding(
            engagement_id=engagement_id,
            fingerprint=fp,
            source=r["source"] or "",
            severity=r["severity"] or "info",
            title=r["title"] or "",
            asset=r["asset"] or "",
            operator_id=operator_id,
            last_seen=r["last_seen"] or "",
            data=_row_data(r),
        ))
    return out


_CMD_SELECT = (
    "SELECT event_type, agent_name, command, target, exit_code, output, timestamp "
    "FROM audit_log WHERE engagement_id = ? ORDER BY timestamp ASC"
)
# Per-command OUTPUT cap on the command-log wire (mirrors HC's src/team_server/sync.py and the
# CP's audit display cap). The full output still travels in the /v1/audit push.
CMD_OUTPUT_WIRE_CAP = 8000


def read_commands(db_path: str, engagement_id: str, *, conn=None) -> list[dict]:
    """Commands the operator ran locally, from Hannibal's audit_log — the 'commands
    run' feed for the Command Post ops dashboard. Read-only; tolerant of an older
    Hannibal DB that has no audit_log table (returns [])."""
    import sqlite3  # lazy: importing this module must not require a DB file

    own = conn is None
    if own:
        conn = sqlite3.connect(f"file:{os.fspath(db_path)}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(_CMD_SELECT, (engagement_id,)).fetchall()
        except sqlite3.OperationalError:
            return []  # no audit_log table on this Hannibal
    finally:
        if own:
            conn.close()
    return [{
        "ts": r["timestamp"] or "",
        "agent_name": r["agent_name"] or "",
        "command": r["command"] or "",
        "target": r["target"] or "",
        "exit_code": r["exit_code"],
        "blocked": (r["event_type"] or "") == "blocked",
        "output": str(r["output"] or "")[:CMD_OUTPUT_WIRE_CAP],
        "output_full_len": len(str(r["output"] or "")),
    } for r in rows]


# Full audit_log projection for /v1/audit — the RICHER feed. Where read_commands
# collapses event_type to a blocked bool and drops output/source_ip, this keeps the
# semantic event_type and every column, ordered by id (chronological arrival) so the
# Command Post's per-operator hash chain links in the same order the operator ran them.
_AUDIT_SELECT = (
    "SELECT id, event_type, agent_name, command, target, output, exit_code, "
    "source_ip, timestamp FROM audit_log WHERE engagement_id = ? ORDER BY id ASC"
)


def read_audit(db_path: str, engagement_id: str, *, conn=None) -> list[dict]:
    """The operator's FULL local audit_log for one engagement — the tamper-evident
    feed for POST /v1/audit. Read-only; tolerant of an older Hannibal DB with no
    audit_log table (returns [])."""
    import sqlite3  # lazy: importing this module must not require a DB file

    own = conn is None
    if own:
        conn = sqlite3.connect(f"file:{os.fspath(db_path)}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(_AUDIT_SELECT, (engagement_id,)).fetchall()
        except sqlite3.OperationalError:
            return []  # no audit_log table on this Hannibal
    finally:
        if own:
            conn.close()
    return [{
        "ts": r["timestamp"] or "",
        "event_type": r["event_type"] or "",
        "agent_name": r["agent_name"] or "",
        "command": r["command"] or "",
        "target": r["target"] or "",
        "output": r["output"] or "",
        "exit_code": r["exit_code"],
        "source_ip": r["source_ip"] or "",
    } for r in rows]


def build_tip_sig(engagement_id: str, operator_id: str, entries: list[dict],
                  client_key_path: str | None) -> dict | None:
    """Best-effort Phase-2 ``tip_sig`` for the /v1/audit body: compute the batch tip with the
    SAME logic the CP uses (``core.operator_audit.compute_tip`` over the FULL ordered log),
    load the operator's mTLS private key, and sign the canonical tip message
    (``core.audit_sig``). Returns ``{"alg": ..., "sig_b64": ...}`` or None on ANY failure (no
    key, unreadable key, unsupported key type, empty batch) so the push proceeds UNSIGNED.
    Never raises — signing is auxiliary to the audit sync."""
    try:
        if not client_key_path:
            return None
        from core import audit_sig, operator_audit

        tip = operator_audit.compute_tip(engagement_id, operator_id, entries)
        if tip is None:
            return None
        with open(client_key_path, "rb") as fh:
            key_pem = fh.read()
        message = audit_sig.canonical_tip_message(
            engagement_id, operator_id, tip.seq, tip.entry_hash)
        alg, sig_b64 = audit_sig.sign_tip(key_pem, message)
        return {"alg": alg, "sig_b64": sig_b64}
    except Exception:
        return None


@dataclass
class CursorStore:
    """Tiny JSON-file store for the per-engagement pull cursor. Aggregate-first P0 keeps it as a flat
    map {engagement_id: opaque_cursor}; the file is created on first write."""
    path: str
    _cache: dict = field(default_factory=dict)

    def _load(self) -> dict:
        if self._cache:
            return self._cache
        try:
            with open(self.path, encoding="utf-8") as fh:
                self._cache = json.load(fh) or {}
        except (FileNotFoundError, ValueError):
            self._cache = {}
        return self._cache

    def get(self, engagement_id: str) -> str | None:
        return self._load().get(engagement_id)

    def set(self, engagement_id: str, cursor: str | None) -> None:
        cache = self._load()
        if cursor is None:
            cache.pop(engagement_id, None)
        else:
            cache[engagement_id] = cursor
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
        os.replace(tmp, self.path)  # atomic


@dataclass
class AgentConfig:
    """All the wiring one operator agent needs. Cert paths feed the mTLS `PushClient`."""
    operator_id: str
    engagement_id: str
    db_path: str
    base_url: str
    client_cert: str | None = None
    client_key: str | None = None
    ca_cert: str | None = None
    verify: bool | str | None = None
    cursor_path: str = ".operator_cursor.json"
    batch_size: int = 500


@dataclass
class SyncResult:
    """Summary of one `run_once`: what was read, how it batched, and the merged delta the server
    reported (summed across batches)."""
    read: int = 0
    batches: int = 0
    pushed: int = 0
    replayed: int = 0
    delta: dict = field(default_factory=lambda: {"new": 0, "updated": 0, "operators_added": 0})
    cursor: str | None = None


def _chunk(seq: list, n: int):
    for i in range(0, len(seq), max(1, n)):
        yield seq[i:i + n]


class SyncAgent:
    """One operator's sync loop. `run_once` reads → pushes (idempotent batches) → advances the pull
    cursor. Reusable across engagements by passing `engagement_id` explicitly."""

    def __init__(self, config: AgentConfig, client: PushClient | None = None) -> None:
        self.cfg = config
        self.cursors = CursorStore(config.cursor_path)
        self._client = client  # injectable for tests; built lazily otherwise

    def _client_for(self) -> PushClient:
        if self._client is None:
            self._client = PushClient(
                self.cfg.base_url, client_cert=self.cfg.client_cert,
                client_key=self.cfg.client_key, ca_cert=self.cfg.ca_cert, verify=self.cfg.verify)
        return self._client

    def run_once(self, engagement_id: str | None = None, *, conn=None,
                 pull: bool = True) -> SyncResult:
        """Push all active in-scope findings for the engagement, then (optionally) pull the merged
        event log to advance the local cursor. Idempotent batches make the whole call retry-safe."""
        eng = engagement_id or self.cfg.engagement_id
        findings = read_findings(self.cfg.db_path, eng, self.cfg.operator_id, conn=conn)
        res = SyncResult(read=len(findings))
        client = self._client_for()

        for batch in _chunk(findings, self.cfg.batch_size):
            pr = client.push(self.cfg.operator_id, eng, batch)
            res.batches += 1
            if pr.replayed:
                # A replay applied NOTHING new server-side; its delta is the original
                # push's, so counting it under `pushed` OR accumulating its delta here
                # would double-count the original push on a retry. It is `replayed` only.
                res.replayed += pr.count
                continue
            res.pushed += pr.count
            for k in ("new", "updated", "operators_added"):
                if k in pr.delta:
                    res.delta[k] = res.delta.get(k, 0) + (pr.delta.get(k) or 0)

        if pull:
            res.cursor = self._advance_cursor(client, eng)
        return res

    def _advance_cursor(self, client: PushClient, engagement_id: str) -> str | None:
        """Drain the merged log from the stored cursor to its tail, persisting the newest cursor so
        the next run resumes there. P0 uses the pull only to keep the cursor warm."""
        from core.cursor import encode_cursor

        cursor = self.cursors.get(engagement_id)
        while True:
            page = client.pull(engagement_id, cursor, limit=self.cfg.batch_size)
            if page.events:
                # Persist the position of the LAST consumed event. next_cursor is None
                # on the final page (and when events <= limit) even though rows WERE
                # returned, so fall back to the last event's seq — otherwise the last
                # page is never saved and every run re-pulls from the head.
                last_seq = page.events[-1].get("seq")
                new_cursor = page.next_cursor or (
                    encode_cursor(last_seq) if last_seq is not None else cursor)
                if new_cursor and new_cursor != cursor:
                    cursor = new_cursor
                    self.cursors.set(engagement_id, cursor)
            if not page.events or not page.next_cursor:
                break  # reached the tail
        return cursor


def run_once(config: AgentConfig, *, conn=None, pull: bool = True) -> SyncResult:
    """One-shot convenience: build an agent from config and run a single sync pass."""
    return SyncAgent(config).run_once(conn=conn, pull=pull)


# ─────────────────────────────────────────────────────────────────────────────────────────────
# Compose entrypoint: mTLS sample push (P0 end-to-end acceptance)
#
# On container start an operator agent has no local Hannibal SQLite to read, so instead of
# `read_findings` it synthesizes a small DETERMINISTIC batch and pushes it over mTLS. The
# fingerprints come from `core.fingerprint.compute_fingerprint` (the same identity the app uses),
# so alice and bob reporting the same asset collapse to ONE aggregate row with `reported_by`
# unioned — the cross-operator merge the Command Post exists to demonstrate. last_seen is a FIXED
# instant so a restarted container recomputes the SAME Idempotency-Key and the server replays it
# (no double-count) rather than re-applying.
# ─────────────────────────────────────────────────────────────────────────────────────────────

# Fixed so the deterministic Idempotency-Key is stable across container restarts.
_SAMPLE_LAST_SEEN = "2026-01-01T00:00:00+00:00"

# (source, asset, severity, title, *identity_parts) — identity feeds compute_fingerprint.
_SAMPLE_SPECS = [
    ("nmap", "10.13.37.5", "critical",
     "OpenSSH 7.2p1 — CVE-2016-0777 information leak", ("tcp", "22", "ssh")),
    ("nuclei", "10.13.37.9", "high",
     "Exposed .git directory over HTTP", ("tcp", "80", "http", "git-exposure")),
]


def sample_findings(engagement_id: str, operator_id: str) -> list[Finding]:
    """Two deterministic `core.Finding`s for the compose E2E, fingerprinted the app's way.

    Operator-independent identity on purpose: both operators push the same fingerprints so the
    aggregate collapses to two rows whose `reported_by` unions {alice, bob}.
    """
    from core.fingerprint import compute_fingerprint

    out: list[Finding] = []
    for source, asset, severity, title, ident in _SAMPLE_SPECS:
        out.append(Finding(
            engagement_id=engagement_id,
            fingerprint=compute_fingerprint(engagement_id, source, *ident),
            source=source,
            severity=severity,
            title=title,
            asset=asset,
            operator_id=operator_id,
            last_seen=_SAMPLE_LAST_SEEN,
            data={"proto": ident[0], "port": ident[1]},
        ))
    return out


def push_sample(*, print_fn=print) -> int:
    """Read the operator env, wait for the Command Post, push a batch over mTLS.

    Batch source: if LOCAL_DB_PATH is set, read REAL findings from that Hannibal
    SQLite (the actual product integration); otherwise synthesize a deterministic
    sample (the zero-dependency e2e default).

    Env: OPERATOR_ID, COMMAND_POST_URL (https://nginx:8443), CLIENT_CERT, CLIENT_KEY, CA_ROOT,
    optional ENGAGEMENT_ID (default eng-1), LOCAL_DB_PATH, READY_TIMEOUT (default 90).
    Returns a process exit code: 0 on a successful push, 1 on any transport/HTTP failure.
    """
    operator_id = os.environ.get("OPERATOR_ID", "operator")
    base_url = os.environ.get("COMMAND_POST_URL", "https://nginx:8443")
    engagement_id = os.environ.get("ENGAGEMENT_ID", "eng-1")
    client_cert = os.environ.get("CLIENT_CERT")
    client_key = os.environ.get("CLIENT_KEY")
    ca_root = os.environ.get("CA_ROOT")
    try:
        ready_timeout = float(os.environ.get("READY_TIMEOUT", "90"))
    except ValueError:
        ready_timeout = 90.0

    # verify against the team CA (CA_ROOT); cert=(CLIENT_CERT, CLIENT_KEY) is the mTLS client leaf.
    client = PushClient(
        base_url, client_cert=client_cert, client_key=client_key,
        ca_cert=ca_root, verify=ca_root or True,
    )
    tag = f"[operator {operator_id}]"
    try:
        if not client.wait_ready(timeout=ready_timeout):
            print_fn(f"{tag} FAIL: {base_url} not ready after {ready_timeout:.0f}s")
            return 1

        db_path = os.environ.get("LOCAL_DB_PATH")
        try:
            if db_path:
                findings = read_findings(db_path, engagement_id, operator_id)
                print_fn(f"{tag} read {len(findings)} findings from {db_path} "
                         f"(engagement {engagement_id})")
            else:
                findings = sample_findings(engagement_id, operator_id)
        except Exception as exc:  # unreadable/missing/corrupt DB -> clean exit, not a traceback
            print_fn(f"{tag} FAIL: could not read findings from "
                     f"{db_path or 'sample'}: {exc!r}")
            return 1
        try:
            res = client.push(operator_id, engagement_id, findings)
        except Exception as exc:  # transport error / non-2xx (raise_for_status) — surface + fail
            print_fn(f"{tag} FAIL: push to {base_url}/v1/push errored: {exc!r}")
            return 1

        print_fn(
            f"{tag} push -> HTTP {res.status_code} key={res.idempotency_key[:12]}… "
            f"count={res.count} replayed={res.replayed} delta={res.delta}"
        )

        # Also push the local command log (audit_log) for the ops dashboard. Auxiliary
        # to the findings sync — a failure here must never fail the run.
        if db_path:
            try:
                commands = read_commands(db_path, engagement_id)
                sent = client.push_activity(operator_id, engagement_id, commands)
                print_fn(f"{tag} pushed {sent} commands from the audit log")
            except Exception as exc:
                print_fn(f"{tag} WARN: activity push skipped: {exc!r}")
            # Full, tamper-evident audit-log sync (P3). Also auxiliary — a failure
            # here must never fail the findings sync.
            try:
                entries = read_audit(db_path, engagement_id)
                # Sign the batch tip with the operator's mTLS key (Phase 2 origin proof).
                # Best-effort: a signing failure yields None and the batch pushes unsigned.
                tip_sig = build_tip_sig(engagement_id, operator_id, entries, client_key)
                synced = client.push_audit(operator_id, engagement_id, entries, tip_sig)
                print_fn(f"{tag} synced {synced} audit entries to the Command Post"
                         f"{' (signed)' if tip_sig else ''}")
            except Exception as exc:
                print_fn(f"{tag} WARN: audit push skipped: {exc!r}")
        return 0
    finally:
        client.close()


def main() -> int:
    return push_sample()


if __name__ == "__main__":
    import sys

    sys.exit(main())
