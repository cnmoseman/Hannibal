"""SQLite schema initialization and connection management.

hannibal.db is opened through SQLCipher (`sqlcipher3`) so it can be encrypted at rest under the
operator passphrase. Encryption is DORMANT until enabled (secrets.enable_db_encryption creates the
salt): with no salt the DB is a plain SQLite file and this module behaves exactly as before. Once
enabled, every connection is keyed with a raw key derived from the passphrase; when the vault is
locked, get_conn raises DatabaseLocked (mapped to a 503 by the API) instead of opening the DB.
"""
from __future__ import annotations

import logging
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Generator

import sqlite3 as _std                  # stdlib driver — used for the plaintext (encryption-off) DB
try:                                    # bundled SQLCipher 4 build; a drop-in DBAPI (Row, executescript…)
    import sqlcipher3.dbapi2 as _cipher
except ImportError:                     # pragma: no cover - keeps the DB usable (unencrypted) if the wheel is absent
    _cipher = None

log = logging.getLogger(__name__)

# get_conn() opens the PLAINTEXT DB with the stdlib driver (so with encryption off nothing changes,
# down to the exception classes) and the ENCRYPTED DB with sqlcipher3. The two drivers have DISJOINT
# exception hierarchies, so code that catches DB errors around a get_conn() connection must catch
# THESE unions — imported as `from src.database import IntegrityError` — not `sqlite3.IntegrityError`,
# or the catch silently stops matching once the DB is encrypted.
def _exc(name: str) -> tuple:
    types = [getattr(_std, name)]
    if _cipher is not None:
        types.append(getattr(_cipher, name))
    return tuple(dict.fromkeys(types))   # de-dupe when sqlcipher3 is absent (both are _std)


Error = _exc("Error")
DatabaseError = _exc("DatabaseError")
IntegrityError = _exc("IntegrityError")
OperationalError = _exc("OperationalError")

# osint_runs.mode for a recon owner-attribution phase (src/recon/attribution.py writes it).
RECON_ATTRIBUTION_MODE = "attribution"
# osint_runs.mode values the recon engine writes that are NOT manual-OSINT-shaped — their
# findings_json holds recon phase events, not {check,data} scan findings — and MUST be excluded from
# the generic osint_runs readers (Scan History, the OSINT report + offline bundle + exec editor,
# /osint/diff, RAG ingest, scoring, the run count, per-target screenshots) so a recon run never shows
# up there as a scan the operator ran. The recon PASSIVE seed deliberately writes mode='passive'
# (manual-shaped, ADR R7, indistinguishable from a hand-run sweep) and is therefore NOT listed here.
RECON_REPORT_ONLY_MODES: tuple[str, ...] = (RECON_ATTRIBUTION_MODE,)
# A parameter-free SQL predicate excluding those modes, e.g. " AND mode NOT IN ('attribution')".
# Safe to inline into a query string: the values are a fixed, code-defined list, never user input. It
# begins with " AND " so it appends after an existing WHERE condition (before any ORDER/GROUP/LIMIT).
EXCLUDE_RECON_REPORT_MODES_SQL: str = (
    " AND mode NOT IN (" + ", ".join(f"'{m}'" for m in RECON_REPORT_ONLY_MODES) + ")"
)

_db_path: str = "./hannibal.db"

# Set True only while the one-time plaintext->encrypted migration is rewriting the file. During that
# window the salt already exists (so get_conn would pick the keyed driver) but the on-disk file is
# still plaintext until the atomic swap — so get_conn must fail CLOSED (DatabaseLocked -> 503) rather
# than open the keyed driver on a plaintext file (which raises a driver DatabaseError -> a 500).
_migrating: bool = False


class DatabaseLocked(RuntimeError):
    """Raised by get_conn/init_db when DB encryption is enabled but the vault is locked.

    The boot-wiring layer maps this to a 503 {"code":"vault_locked"} so every data route fails
    closed until the operator unlocks (the 218 get_conn call sites never each need their own guard).
    Dormant while encryption is off (no salt) — get_conn never raises it in the default state."""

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
    target_host     TEXT,
    target_ip       TEXT,
    target_url      TEXT,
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

-- Autonomous run records (ADR 0005/0006; generalized by recon-engine ADR R7). One row per
-- autonomous run of any kind; its receipts-grounded findings live in `findings` tagged
-- source + run_id. `kind` distinguishes offensive autopilot runs ('autopilot') from recon
-- runs ('recon') in this one shared table — no parallel table. `autonomy` records the dial
-- level a recon run ran under (NULL for autopilot).
CREATE TABLE IF NOT EXISTS autopilot_runs (
    id              TEXT PRIMARY KEY,
    engagement_id   TEXT NOT NULL,
    target          TEXT,
    engagement_type TEXT,
    kind            TEXT NOT NULL DEFAULT 'autopilot',
    autonomy        TEXT,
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

    from src.safeguards import secrets
    keyed = secrets.db_encryption_enabled()
    key_hex = None
    if keyed:
        if not secrets.secret_available():
            raise DatabaseLocked("cannot initialize the encrypted database while the vault is locked")
        if _cipher is None:
            raise RuntimeError("DB encryption is enabled but the sqlcipher3 driver is not installed")
        key_hex = secrets.db_key_hex()
        global _migrating
        _migrating = True                                 # fail get_conn closed during the file rewrite
        try:
            _migrate_plaintext_if_needed(_db_path, key_hex)   # one-time encrypt of a legacy plaintext DB
        finally:
            _migrating = False

    driver = _cipher if keyed else _std
    conn = driver.connect(_db_path)
    try:
        if key_hex:
            _apply_key(conn, key_hex)
        conn.executescript(SCHEMA)
        _migrate(conn)
        conn.commit()
    finally:
        conn.close()


def _migrate_plaintext_if_needed(path: str, key_hex: str) -> None:
    """When DB encryption is enabled but hannibal.db is still a legacy PLAINTEXT file, encrypt it
    in place with SQLCipher — atomically and crash-safely. The plaintext is never mutated until the
    keyed copy is fully exported+fsynced; the old plaintext is kept as <path>.pre-encrypt.bak (SHRED
    IT after verifying). Only ever runs when encryption is enabled, so it always uses sqlcipher3."""
    tmp = path + ".enc.tmp"

    # Recover an interrupted final swap: a crash BETWEEN the two os.replace calls below leaves the
    # main file gone but a complete (fsynced) keyed copy at .enc.tmp — finish the swap, don't boot
    # empty. (A crash BEFORE the first replace leaves a partial .enc.tmp AND the intact main file;
    # that case is handled by removing the stale tmp before a fresh export, further down.)
    if not os.path.exists(path) and os.path.exists(tmp):
        os.replace(tmp, path)

    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return                                            # fresh DB — nothing to migrate

    # Already keyed with our key? Then no migration.
    probe = _cipher.connect(path)
    try:
        _apply_key(probe, key_hex)
        probe.execute("SELECT count(*) FROM sqlite_master")
        return
    except _cipher.DatabaseError:
        pass
    finally:
        probe.close()

    # Not keyed — is it plaintext (readable unkeyed via the sqlcipher3 driver)?
    src = _cipher.connect(path)
    try:
        src.execute("SELECT count(*) FROM sqlite_master")   # succeeds only for a plaintext DB
    except _cipher.DatabaseError as exc:
        src.close()
        raise _cipher.DatabaseError(
            f"{path} is neither readable with the current key nor plaintext — wrong passphrase "
            f"or a foreign/corrupt DB; refusing to migrate") from exc

    if os.path.exists(tmp):
        os.remove(tmp)                                     # drop a partial tmp from a pre-replace crash
    tmp_sql = tmp.replace("'", "''")                       # escape for the ATTACH string literal
    try:
        src.execute("PRAGMA wal_checkpoint(TRUNCATE)")      # flush WAL into the main file first
        src.execute(f"ATTACH DATABASE '{tmp_sql}' AS enc KEY \"x'{key_hex}'\"")
        src.execute("SELECT sqlcipher_export('enc')")
        src.execute("DETACH DATABASE enc")
    finally:
        src.close()
    fd = os.open(tmp, os.O_RDONLY)                          # durability: the keyed copy is on disk
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    bak = path + ".pre-encrypt.bak"
    os.replace(path, bak)                                  # keep the plaintext aside (shred after verify)
    os.replace(tmp, path)                                   # atomic swap into place (same filesystem)
    # The .bak is a COMPLETE plaintext copy of the store — it defeats at-rest encryption until it is
    # shredded. Tighten it to 0600 (os.replace preserved the original's mode, often 0644) and warn
    # loudly so the operator removes it once the encrypted DB is verified.
    try:
        os.chmod(bak, stat.S_IRUSR | stat.S_IWUSR)         # 0600; best-effort on non-POSIX
    except OSError:
        pass
    log.warning("DB encrypted in place; a PLAINTEXT backup remains at %s — verify the encrypted "
                "store, then SHRED the backup (it defeats at-rest encryption until removed).", bak)


def _migrate(conn: sqlite3.Connection) -> None:
    """Idempotent column adds for existing DBs (CREATE TABLE IF NOT EXISTS won't
    alter a table that already exists)."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
    if "source_ip" not in cols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN source_ip TEXT")
    # Per-command target resolution captured at run time (host it named, the IP that host resolved
    # to on the operator's box, and the website URL when the target carried a scheme). Lets the CP
    # attribute an operator-run command to the matching asset even across hostname<->IP.
    if "target_host" not in cols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN target_host TEXT")
    if "target_ip" not in cols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN target_ip TEXT")
    if "target_url" not in cols:
        conn.execute("ALTER TABLE audit_log ADD COLUMN target_url TEXT")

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

    # autopilot_runs: generalized into a shared autonomous-run record (recon-engine ADR R7).
    # `kind` separates recon runs from offensive autopilot runs in one table; `autonomy`
    # records the dial level a recon run ran under. Both defaulted/nullable so existing
    # autopilot rows and writers are unchanged.
    apcols = {r[1] for r in conn.execute("PRAGMA table_info(autopilot_runs)").fetchall()}
    if apcols:  # table exists
        if "kind" not in apcols:
            conn.execute("ALTER TABLE autopilot_runs ADD COLUMN kind TEXT NOT NULL DEFAULT 'autopilot'")
        if "autonomy" not in apcols:
            conn.execute("ALTER TABLE autopilot_runs ADD COLUMN autonomy TEXT")

    # active_funnel_state: footprint meter columns added after the table shipped.
    afcols = {r[1] for r in conn.execute("PRAGMA table_info(active_funnel_state)").fetchall()}
    if afcols:  # table exists
        if "total_requests" not in afcols:
            conn.execute("ALTER TABLE active_funnel_state ADD COLUMN total_requests INTEGER NOT NULL DEFAULT 0")
        if "total_blocks" not in afcols:
            conn.execute("ALTER TABLE active_funnel_state ADD COLUMN total_blocks INTEGER NOT NULL DEFAULT 0")


def _apply_key(conn, key_hex: str) -> None:
    """PRAGMA key must be the FIRST statement on a keyed connection, before any other access."""
    conn.execute(f"PRAGMA key = \"x'{key_hex}'\"")


@contextmanager
def get_conn() -> Generator["_std.Connection", None, None]:
    from src.safeguards import secrets

    keyed = secrets.db_encryption_enabled()
    if _migrating or (keyed and not secrets.secret_available()):
        # Fail closed BEFORE opening a handle. `_migrating` gates UNCONDITIONALLY (not just the keyed
        # branch): during a vault reset the wipe deletes .db_salt, which flips `keyed` False — if the
        # guard only covered the keyed branch, a concurrent request would then fall through to the
        # stdlib driver and re-create a fresh plaintext hannibal.db that survives the "total wipe".
        # Also never open the keyed driver on the still-plaintext file mid-migration (that would 500).
        raise DatabaseLocked("vault is locked — unlock to access the database")
    if keyed and _cipher is None:
        raise RuntimeError("DB encryption is enabled but the sqlcipher3 driver is not installed")
    driver = _cipher if keyed else _std   # plaintext → stdlib (byte-identical), encrypted → sqlcipher3
    key_hex = secrets.db_key_hex() if keyed else None

    conn = driver.connect(_db_path, check_same_thread=False)
    try:
        if key_hex:
            _apply_key(conn, key_hex)     # first, before any other statement
        conn.row_factory = driver.Row
        conn.execute("PRAGMA foreign_keys=ON")
        # Wait up to 30s for the single WAL writer instead of the 5s default, so a burst of
        # concurrent writes (background funnel/autopilot tasks + request handlers) doesn't
        # raise "database is locked" and 500 the request / crash the task.
        conn.execute("PRAGMA busy_timeout=30000")
        yield conn
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        conn.close()
