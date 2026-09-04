"""SQLite schema initialization and connection management."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator

_db_path: str = "./hannibal.db"

# Anchor for relative DB/store paths: the repo root (this file is <repo>/src/database.py).
_REPO_ROOT = Path(__file__).resolve().parent.parent


def anchor_path(path: str) -> str:
    """Resolve a relative path against the REPO ROOT, not the process CWD.

    The audit trail lives in this DB, and losing it is a critical failure. With a CWD-relative
    path, launching Hannibal from a different directory silently opens a fresh, empty
    ``hannibal.db`` next to wherever it was started — the operator's whole history appears gone.
    Anchoring to the repo root makes a restart from anywhere open the SAME store. Absolute paths
    are honored as-is, so an operator who points config at an explicit location still wins.
    In the normal case (launched from the repo root, as run.sh does) this resolves to the exact
    same file as before, so no existing DB moves."""
    p = Path(path)
    return str(p if p.is_absolute() else (_REPO_ROOT / p))

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS engagements (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT,
    scope_json  TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    agent_name      TEXT,
    command         TEXT,
    target          TEXT,
    output          TEXT,
    exit_code       INTEGER,
    source_ip       TEXT,
    timestamp       TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id       TEXT NOT NULL,
    attack_technique_id TEXT,
    title               TEXT NOT NULL,
    description         TEXT,
    severity            TEXT,
    created_at          TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

-- L3 autopilot runs (ADR 0005/0006). One row per autonomous run; its receipts-grounded
-- findings live in `findings` tagged source='autopilot' + run_id.
CREATE TABLE IF NOT EXISTS autopilot_runs (
    id              TEXT PRIMARY KEY,
    engagement_id   TEXT NOT NULL,
    target          TEXT,
    engagement_type TEXT,
    status          TEXT NOT NULL DEFAULT 'running',
    step_cap        INTEGER,
    time_cap_secs   REAL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

CREATE TABLE IF NOT EXISTS pending_commands (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   TEXT NOT NULL,
    agent_name      TEXT NOT NULL,
    command         TEXT NOT NULL,
    rationale       TEXT,
    status          TEXT NOT NULL DEFAULT 'pending',
    created_at      TEXT NOT NULL,
    decided_at      TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

CREATE TABLE IF NOT EXISTS osint_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   TEXT NOT NULL,
    target          TEXT NOT NULL,
    mode            TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'running',
    findings_json   TEXT,
    next_steps_json TEXT,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

CREATE TABLE IF NOT EXISTS osint_findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id   TEXT NOT NULL,
    source          TEXT NOT NULL,
    finding_type    TEXT NOT NULL,
    title           TEXT NOT NULL,
    data_json       TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

-- Non-destructive, report-scoped edits applied at render time by the AI report
-- editor. Edits NEVER mutate osint_findings; clearing a row reverts the report to
-- its auto-generated form. report_type is kept for future report kinds ('executive'
-- only for now).
CREATE TABLE IF NOT EXISTS report_overrides (
    engagement_id   TEXT NOT NULL,
    report_type     TEXT NOT NULL DEFAULT 'executive',
    overrides_json  TEXT NOT NULL DEFAULT '{}',
    history_json    TEXT NOT NULL DEFAULT '[]',
    updated_at      TEXT,
    PRIMARY KEY (engagement_id, report_type),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

CREATE TABLE IF NOT EXISTS engagement_methodology (
    engagement_id   TEXT PRIMARY KEY,
    content         TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'draft',   -- draft | changes_requested | ai_approved | approved
    review_json     TEXT NOT NULL DEFAULT '{}',      -- last AI review: {approved, issues[]}
    config_hash     TEXT NOT NULL DEFAULT '',        -- engagement config hash at approval (staleness check)
    created_at      TEXT,
    updated_at      TEXT,
    approved_at     TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

-- Engagement Intel RAG: embedded chunks of an engagement's gathered intelligence
-- (OSINT findings, commands, curated findings, parser/raw files). `embedding` is a
-- float32 vector serialized with numpy.tobytes(); `ref` is source provenance for
-- incremental re-indexing. Retrieval loads an engagement's rows and does cosine top-K.
CREATE TABLE IF NOT EXISTS intel_chunks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    source        TEXT NOT NULL,
    host          TEXT,
    kind          TEXT,
    text          TEXT NOT NULL,
    ref           TEXT,
    embedding     BLOB NOT NULL,
    updated_at    TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);
CREATE INDEX IF NOT EXISTS idx_intel_chunks_eng ON intel_chunks(engagement_id);

-- Active-recon funnel: the staged narrowing of the passive surface. One row per node
-- (host/IP) with its furthest-passed stage; eliminated nodes keep their stage+reason
-- (never deleted) so the dashboard can show + re-include them. Config (stealth profile,
-- score threshold) is one row per engagement.
CREATE TABLE IF NOT EXISTS active_funnel_nodes (
    engagement_id     TEXT NOT NULL,
    value             TEXT NOT NULL,
    ntype             TEXT NOT NULL,
    stage             TEXT NOT NULL,
    selected          INTEGER NOT NULL DEFAULT 0,
    eliminated_stage  TEXT,
    eliminated_reason TEXT,
    data_json         TEXT NOT NULL DEFAULT '{}',
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (engagement_id, value),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);
CREATE INDEX IF NOT EXISTS idx_active_funnel_eng ON active_funnel_nodes(engagement_id);

CREATE TABLE IF NOT EXISTS active_funnel_state (
    engagement_id   TEXT PRIMARY KEY,
    stealth_profile TEXT NOT NULL DEFAULT 'polite',
    score_threshold REAL NOT NULL DEFAULT 60.0,
    total_requests  INTEGER NOT NULL DEFAULT 0,
    total_blocks    INTEGER NOT NULL DEFAULT 0,
    updated_at      TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

-- Team Server CLIENT: last push/sync result per engagement to the remote Command
-- Post. This instance is a client that pushes its own findings up; it does NOT
-- host a hub. (The Command Post is a separate service — command-post/.)
CREATE TABLE IF NOT EXISTS ts_sync_state (
    engagement_id TEXT PRIMARY KEY,
    last_push_at  TEXT,
    read          INTEGER NOT NULL DEFAULT 0,
    pushed        INTEGER NOT NULL DEFAULT 0,
    replayed      INTEGER NOT NULL DEFAULT 0,
    delta_json    TEXT NOT NULL DEFAULT '{}',
    ok            INTEGER NOT NULL DEFAULT 0,
    message       TEXT NOT NULL DEFAULT ''
);

-- Team Findings (bidirectional sync, PULL half): a READ-ONLY local mirror of the Command
-- Post's merged cross-operator findings for an engagement this operator is enrolled in, so
-- an operator can SEE what teammates found. Deliberately SEPARATE from `findings`: nothing
-- here feeds _fp / findings_store.list_findings / reports / RAG / the push read, so a pulled
-- teammate finding can NEVER be re-pushed under this operator's cert (attribution-forgery is
-- structurally impossible). No FK to engagements (mirror rows, like ts_sync_state); the row
-- set for an engagement is fully replaced on each pull (a fingerprint the CP purged vanishes).
CREATE TABLE IF NOT EXISTS team_findings (
    engagement_id    TEXT NOT NULL,
    fingerprint      TEXT NOT NULL,
    source           TEXT,
    severity         TEXT,
    title            TEXT,
    asset            TEXT,
    reported_by_json TEXT NOT NULL DEFAULT '[]',   -- operator ids who reported it (attribution)
    first_seen       TEXT,
    last_seen        TEXT,
    promoted         INTEGER NOT NULL DEFAULT 0,
    withdrawn        INTEGER NOT NULL DEFAULT 0,
    withdrawn_by_json TEXT NOT NULL DEFAULT '[]',
    lead_withdrawn   INTEGER NOT NULL DEFAULT 0,
    withdrawn_reason TEXT,
    data_json        TEXT NOT NULL DEFAULT '{}',
    pulled_at        TEXT NOT NULL,
    PRIMARY KEY (engagement_id, fingerprint)   -- mirrors the CP findings_agg identity
);
CREATE INDEX IF NOT EXISTS idx_team_findings_eng ON team_findings(engagement_id);

-- Team Findings PULL status per engagement (twin of ts_sync_state; no cursor — the MVP pull
-- is a full snapshot, not an incremental delta).
CREATE TABLE IF NOT EXISTS ts_pull_state (
    engagement_id TEXT PRIMARY KEY,
    last_pull_at  TEXT,
    count         INTEGER NOT NULL DEFAULT 0,
    ok            INTEGER NOT NULL DEFAULT 0,
    message       TEXT NOT NULL DEFAULT ''
);

-- Continuous monitoring (W6). Asset inventory is a host→port→technology→finding PROJECTION
-- over active_funnel_nodes.data_json + findings — materialized so the dashboard/report can
-- render the tree and so a scheduled rescan can diff each host's content_hash to re-attack
-- ONLY what changed. One row per (engagement, host); content_hash is the incremental-diff key.
CREATE TABLE IF NOT EXISTS inventory_assets (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    ip            TEXT,
    cname         TEXT,
    ports_json    TEXT NOT NULL DEFAULT '[]',
    tech_json     TEXT NOT NULL DEFAULT '[]',
    takeover_json TEXT,
    content_hash  TEXT NOT NULL,
    alive         INTEGER NOT NULL DEFAULT 1,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);
CREATE INDEX IF NOT EXISTS idx_inventory_eng ON inventory_assets(engagement_id);

-- Scheduled re-scan config. DEFAULT-DISABLED per engagement (enabled=0): a schedule never
-- runs until the operator explicitly turns it on. The asyncio scheduler polls this table.
CREATE TABLE IF NOT EXISTS rescan_schedules (
    engagement_id TEXT PRIMARY KEY,
    enabled       INTEGER NOT NULL DEFAULT 0,
    cadence_secs  INTEGER NOT NULL DEFAULT 86400,
    stages_json   TEXT NOT NULL DEFAULT '[]',
    next_run_at   TEXT,
    last_run_at   TEXT,
    last_status   TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

-- One row per re-scan run (scheduled or manual) — the rescan history + the incremental diff
-- it produced (which hosts changed, the findings delta).
CREATE TABLE IF NOT EXISTS rescan_runs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id       TEXT NOT NULL,
    trigger             TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'running',
    started_at          TEXT NOT NULL,
    finished_at         TEXT,
    changed_json        TEXT,
    findings_delta_json TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);
CREATE INDEX IF NOT EXISTS idx_rescan_runs_eng ON rescan_runs(engagement_id);
"""


def init_db(path: str = "./hannibal.db") -> None:
    global _db_path
    _db_path = anchor_path(path)              # repo-root-anchored so a restart never forks the store
    Path(_db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(_db_path) as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Idempotent column adds for existing DBs (CREATE TABLE IF NOT EXISTS won't
    alter a table that already exists)."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
    if "source_ip" not in cols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN source_ip TEXT")

    # findings: autopilot tagging + receipts (ADR 0005). source distinguishes
    # autopilot findings so curated reports can exclude them; evidence is the cite-or-omit
    # quote from raw tool output; run_id scopes a finding to one autonomous run.
    fcols = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
    if "source" not in fcols:
        conn.execute("ALTER TABLE findings ADD COLUMN source TEXT DEFAULT 'manual'")
    if "run_id" not in fcols:
        conn.execute("ALTER TABLE findings ADD COLUMN run_id TEXT")
    if "target" not in fcols:
        conn.execute("ALTER TABLE findings ADD COLUMN target TEXT")
    if "evidence" not in fcols:
        conn.execute("ALTER TABLE findings ADD COLUMN evidence TEXT")
    if "command" not in fcols:                    # provenance: the tool command that proved it
        conn.execute("ALTER TABLE findings ADD COLUMN command TEXT")
    # Unified findings store (the findings-bridge): the `findings` table is promoted into the
    # canonical, deduplicated store every source feeds and both reports render. All columns are
    # nullable/defaulted so the existing autopilot/import writers keep working unchanged.
    _add_finding_cols = [
        ("fingerprint", "TEXT"),          # deterministic per-source dedup key (== reconcile key)
        ("unique_id_from_tool", "TEXT"),  # a tool's own stable id (nuclei template-id, CVE, …)
        ("category", "TEXT"),             # finding class (vulnerability / exposure / open-port / …)
        ("remediation", "TEXT"),
        ("refs", "TEXT"),                 # JSON list of reference URLs
        ("asset", "TEXT"),                # host / domain / ip the finding is on
        ("endpoint", "TEXT"),             # url / port / path within the asset
        ("cve_ids", "TEXT"),              # JSON list
        ("cwe", "TEXT"),
        ("cvss", "REAL"),
        ("epss", "REAL"),
        ("active", "INTEGER NOT NULL DEFAULT 1"),
        ("verified", "INTEGER NOT NULL DEFAULT 0"),
        ("false_positive", "INTEGER NOT NULL DEFAULT 0"),
        ("risk_accepted", "INTEGER NOT NULL DEFAULT 0"),
        ("mitigated", "INTEGER NOT NULL DEFAULT 0"),
        ("out_of_scope", "INTEGER NOT NULL DEFAULT 0"),
        ("do_not_reactivate", "INTEGER NOT NULL DEFAULT 0"),
        ("promoted", "INTEGER NOT NULL DEFAULT 0"),   # explicit "promote to report" gate
        ("exploitable", "INTEGER"),                    # tri-state triage: NULL=unassessed, 1=exploitable, 0=not
        ("port", "INTEGER"),              # the asset's primary responding port (host→port→tech projection)
        ("tech", "TEXT"),                 # the asset's technology stack (comma-joined) for the inventory projection
        ("mitigated_at", "TEXT"),         # when a rescan reconciled this finding as resolved (drives CP withdrawal)
        ("first_seen", "TEXT"),
        ("last_seen", "TEXT"),
        ("closed_at", "TEXT"),
        ("reopened_at", "TEXT"),
        ("status_updated_at", "TEXT"),   # monotonic stamp bumped on a retraction-flag change; folds into the CP push idempotency key
        ("data_json", "TEXT"),
    ]
    for col, decl in _add_finding_cols:
        if col not in fcols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {decl}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_eng ON findings(engagement_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(engagement_id, fingerprint)")

    # active_funnel_state: footprint meter columns added after the table shipped.
    afcols = {r[1] for r in conn.execute("PRAGMA table_info(active_funnel_state)").fetchall()}
    if afcols:  # table exists
        if "total_requests" not in afcols:
            conn.execute("ALTER TABLE active_funnel_state ADD COLUMN total_requests INTEGER NOT NULL DEFAULT 0")
        if "total_blocks" not in afcols:
            conn.execute("ALTER TABLE active_funnel_state ADD COLUMN total_blocks INTEGER NOT NULL DEFAULT 0")


@contextmanager
def get_conn() -> Generator[sqlite3.Connection, None, None]:
    conn = sqlite3.connect(_db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    # Wait up to 30s for the single WAL writer instead of the 5s default, so a burst of
    # concurrent writes (background funnel/autopilot tasks + request handlers) doesn't
    # raise "database is locked" and 500 the request / crash the task.
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
