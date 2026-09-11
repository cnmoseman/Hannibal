"""Post-unlock bootstrap — the boot latch that arms whole-DB at-rest encryption.

Commit 1 gave `src/database.py` a SQLCipher path that fails closed (`DatabaseLocked`) when the
DB is encrypted but the vault is locked. This module is the wiring that makes that path usable:

  * `post_unlock_bootstrap(app)` — the ONE idempotent place that touches the DB at startup:
    init_db (running the one-time plaintext->encrypted migration when armed), the first-run
    seeds, and the DB-reading background loops. Called from the lifespan when the DB is
    reachable, and again on the FIRST vault unlock (so a fresh install that boots locked
    lazily starts once the operator sets a passphrase). Guarded by `app.state.db_ready`.
  * `can_bootstrap()` / `secrets.db_locked()` — bootstrap runs unless we are locked out of an
    ENCRYPTED DB. A plaintext install (no salt) has `db_locked()` False and boots exactly as
    before encryption, with no passphrase required.
  * `maybe_arm_encryption()` — ENCRYPT-BY-DEFAULT: arms encryption whenever a passphrase is in
    effect (vault create OR unlock), unless opted out with HANNIBAL_DISABLE_DB_ENCRYPTION=1 or the
    sqlcipher3 driver is missing. Because a passphrase is required to key the store, this is
    effectively "encrypt-on-unlock" — a headless deploy that never sets HANNIBAL_SECRET and never
    unlocks stays plaintext until a passphrase is supplied.
  * `establish_headless_vault()` / `boot_database(app)` — the boot sequence, factored out of the
    lifespan so it is unit-testable: establish the vault from HANNIBAL_SECRET (fail CLOSED on a
    wrong secret — drop the bad env value so nothing downstream treats the process as unlocked),
    arm + prime the key, then bootstrap or stay locked.
  * `checkpoint_on_lock()` — flush the WAL (non-blocking) on a final keyed connection before the
    key is dropped on lock.

Kept as a standalone module (not in main.py) so the settings vault route can call it without
importing the app entrypoint — main.py imports the routers, so a route importing main would cycle.
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path

from src.config import load_config
from src.safeguards import secrets

log = logging.getLogger(__name__)

# Opt-out for encrypt-by-default. When set, a passphrase in effect does NOT arm encryption; the
# store stays plaintext.
_DISABLE_ENV = "HANNIBAL_DISABLE_DB_ENCRYPTION"


def can_bootstrap() -> bool:
    """True when the DB is reachable now: plaintext (no encryption) or encrypted-and-unlocked.
    False only when encryption is armed but the vault is locked (bootstrap waits for unlock)."""
    return not secrets.db_locked()


def maybe_arm_encryption() -> bool:
    """Arm whole-DB SQLCipher encryption (encrypt-by-default), unless opted out.

    Call whenever a passphrase is in effect (vault create OR unlock). Writes the stable salt so the
    DB becomes a keyed store; an EXISTING plaintext DB is then migrated in place by init_db's
    one-time `_migrate_plaintext_if_needed` (data preserved, plaintext kept as .pre-encrypt.bak).
    A fresh install just gets a keyed DB created directly. No-op — returns False — when the opt-out
    env HANNIBAL_DISABLE_DB_ENCRYPTION=1 is set or encryption is already armed. Does NOT prime the
    key or run init_db; the caller does that (secrets.set_db_key + the bootstrap/migration step),
    so the arm decision stays separable from the DB work. Returns True only when it just armed."""
    if os.getenv(_DISABLE_ENV) == "1":
        log.info("DB encryption disabled (%s=1) — store stays plaintext", _DISABLE_ENV)
        return False
    if secrets.db_encryption_enabled():
        return False
    # Refuse to arm if the SQLCipher driver is absent — arming writes a salt that would make every
    # get_conn raise (RuntimeError) forever, bricking the store on a host where the wheel is missing.
    import src.database as _db
    if _db._cipher is None:
        log.warning("sqlcipher3 driver not installed — NOT arming DB encryption; store stays plaintext")
        return False
    secrets.enable_db_encryption()   # writes the stable salt; requires the verifier (already set)
    log.info("Whole-DB at-rest encryption armed (SQLCipher) — any existing data migrates in place.")
    return True


def run_init_db() -> None:
    """init_db against the configured path — opens/creates the store and runs the one-time
    plaintext->encrypted migration when encryption is armed. Blocking; call via asyncio.to_thread."""
    from src.database import init_db
    init_db(load_config().database.path)


def rollback_arm_if_safe() -> None:
    """After a FAILED arm/migration, drop the just-written salt ONLY if the on-disk DB is not
    actually encrypted yet (still stdlib-readable, or absent) — so the store returns to a consistent
    plaintext state. If the file already migrated to ciphertext, the salt is KEPT (removing it would
    strand an unreadable DB); the next boot+unlock re-derives the key and opens it."""
    import sqlite3
    from src.database import anchor_path

    path = anchor_path(load_config().database.path)
    if os.path.exists(path) and os.path.getsize(path) > 0:
        try:
            sqlite3.connect(path).execute("SELECT count(*) FROM sqlite_master").fetchone()
        except Exception:
            return   # stdlib can't read it -> already encrypted (or corrupt): keep the salt
    secrets.disable_db_encryption()


def _seed_if_empty() -> None:
    """Insert the sample engagement if no engagements exist yet."""
    from src.database import get_conn
    import json
    from datetime import datetime, timezone

    with get_conn() as conn:
        count = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
        if count > 0:
            return

        eid = "sample-engagement-001"
        ts = datetime.now(timezone.utc).isoformat()
        scope = {
            "cidrs": [],
            "ips": [],
            "domains": ["scanme.nmap.org"],
            "time_window": None,
            "current_phase": "osint",
        }
        conn.execute(
            """INSERT INTO engagements (id, name, description, scope_json, status, created_at, updated_at)
               VALUES (?, ?, ?, ?, 'active', ?, ?)""",
            (
                eid,
                "Sample",
                "Sample engagement against scanme.nmap.org — the host Nmap provides for authorized scan testing.",
                json.dumps(scope),
                ts, ts,
            ),
        )
        log.info("Seeded sample engagement: %s", eid)


def _bootstrap_db_sync() -> None:
    """The blocking DB half of bootstrap (run off the event loop): open/create the DB — which
    runs the one-time plaintext->encrypted migration when encryption is armed — then seed."""
    run_init_db()
    log.info("Database ready: %s", load_config().database.path)

    # First-run demo: a fresh install (the DB is gitignored, so every clone starts blank) gets ONE
    # fictional demo engagement (Cannae) so the guided tour has data. No-ops once any engagement
    # exists, so it never touches a real operator's data. Never seeded into a test run. Best-effort.
    if "pytest" not in sys.modules:
        try:
            from scripts.seed_demo_engagements import ensure_first_run_demo
            if ensure_first_run_demo():
                log.info("First run — seeded the Cannae demo engagement (fictional sample data).")
        except Exception:
            log.warning("first-run demo seed skipped", exc_info=True)

    _seed_if_empty()
    sweep_artifacts_if_needed()


# Marker recording that a full artifact-encryption sweep has completed, so the walk is skipped on
# subsequent boots. Missing marker => a partial/never-run sweep; the sweep itself is idempotent and
# resumable (per-file header peek), so re-running after a crash is safe.
_SWEEP_MARKER = Path("./data/.artifacts_encrypted")


def sweep_artifacts_if_needed() -> None:
    """Encrypt pre-existing plaintext artifacts (engagement markdown, screenshots, audit.log) once
    the vault is unlocked and encryption is armed. Guarded by a completion marker so the directory
    walk runs only until it has migrated a tree; new files are already written encrypted. Best-effort
    — a failure here must not break boot (data routes keep working)."""
    # Never sweep under pytest: the walk uses relative real-repo paths (data/engagements,
    # data/screenshots, audit.log), so running it in the suite would encrypt a developer's real
    # artifacts. The sweep engine (artifact_store.sweep_encrypt_artifacts / audit_trail.
    # encrypt_existing_log) is covered directly with isolated tmp paths in test_artifact_encryption.
    if "pytest" in sys.modules:
        return
    if _SWEEP_MARKER.exists():
        return
    if not (secrets.file_encryption_enabled() and secrets.secret_available()):
        return
    try:
        from src.safeguards import artifact_store, audit_trail
        n = artifact_store.sweep_encrypt_artifacts()
        audit_trail.encrypt_existing_log()
        _SWEEP_MARKER.parent.mkdir(parents=True, exist_ok=True)
        _SWEEP_MARKER.write_text("done\n", encoding="utf-8")
        if n:
            log.info("Artifact encryption sweep: migrated %d file(s) to at-rest encryption.", n)
    except Exception:
        log.warning("artifact encryption sweep skipped (will retry next boot)", exc_info=True)


def _start_background_loops(app) -> None:
    """Start the DB-reading background loops (scheduler + team auto-sync). Task handles are stored
    on app.state so the lifespan shutdown can cancel them. Never started under pytest, and each is
    hard-off via its own env kill-switch. The loops themselves skip each tick while the vault is
    locked (they never crash on a locked DB)."""
    app.state.scheduler_task = None
    app.state.team_sync_task = None
    if "pytest" in sys.modules:
        return

    if os.getenv("HANNIBAL_DISABLE_SCHEDULER") == "1":
        log.info("Rescan scheduler disabled (HANNIBAL_DISABLE_SCHEDULER=1)")
    else:
        from src.scheduler import scheduler_loop
        app.state.scheduler_task = asyncio.create_task(scheduler_loop())

    if os.getenv("HANNIBAL_DISABLE_TEAM_SYNC") == "1":
        log.info("Team auto-sync disabled (HANNIBAL_DISABLE_TEAM_SYNC=1)")
    else:
        from src.team_server.autosync import team_autosync_loop
        app.state.team_sync_task = asyncio.create_task(team_autosync_loop())


async def post_unlock_bootstrap(app) -> None:
    """Idempotent DB startup: initialize the store (running the plaintext->encrypted migration when
    armed), seed, and start the DB-reading loops — ONCE. Safe to call from the lifespan (when the
    DB is reachable at boot) and again on the first vault unlock. Subsequent calls no-op via the
    `db_ready` latch; re-priming the key on later unlocks is the caller's job (secrets.set_db_key)."""
    lock = getattr(app.state, "_bootstrap_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        app.state._bootstrap_lock = lock
    async with lock:
        if getattr(app.state, "db_ready", False):
            return
        await asyncio.to_thread(_bootstrap_db_sync)
        _start_background_loops(app)
        app.state.db_ready = True


def checkpoint_on_lock() -> None:
    """Flush the WAL on a final keyed connection before the DB key is dropped on lock, so no
    un-checkpointed frames are left behind. Uses a PASSIVE checkpoint so /vault/lock stays
    responsive even if a writer is active (it never blocks on the busy handler). Best-effort; a
    no-op on a plaintext or already locked DB."""
    if not secrets.db_encryption_enabled() or not secrets.secret_available():
        return
    try:
        from src.database import get_conn
        with get_conn() as conn:
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
    except Exception:
        log.debug("pre-lock WAL checkpoint skipped", exc_info=True)


def establish_headless_vault() -> None:
    """At boot, if HANNIBAL_SECRET/.env supplies a passphrase, establish the vault: create it on a
    fresh install, or VALIDATE it on an existing one. On a WRONG secret, fail CLOSED — log and drop
    the bad env value so nothing downstream (secret_available/can_bootstrap, which read the env)
    treats the process as unlocked, arms a wrong key, or migrates the DB under it. No-op with no
    passphrase supplied."""
    env_secret = secrets._current_passphrase()
    if not env_secret:
        return
    try:
        if not secrets.is_initialized():
            # Headless create: the operator set HANNIBAL_SECRET deliberately, so honor it even if it
            # is under the interactive >=8 floor (a short secret must not silently boot-lock a fresh
            # deploy). Warn so they can strengthen it. Existing installs take the unlock branch, which
            # never had a length check, so nothing regresses there.
            if len(env_secret.strip()) < secrets._MIN_PASSPHRASE_LEN:
                log.warning("HANNIBAL_SECRET is under %d characters — consider a longer passphrase",
                            secrets._MIN_PASSPHRASE_LEN)
            secrets.initialize_vault(env_secret, enforce_min_len=False)
        else:
            secrets.unlock(env_secret)   # raises SecretsError on a wrong passphrase
    except secrets.SecretsError:
        log.error("HANNIBAL_SECRET rejected — starting locked; unlock via the API to continue")
        os.environ.pop(secrets._SECRET_ENV, None)   # fail closed: a wrong secret must not pass gates
        secrets.clear_session_passphrase()


def maybe_arm_file_encryption() -> bool:
    """Arm artifact/audit at-rest encryption (encrypt-by-default), sharing the DB opt-out env so a
    single HANNIBAL_DISABLE_DB_ENCRYPTION=1 keeps the whole install plaintext. Returns True only when
    it just armed.

    Gated on the SAME SQLCipher-driver check as the DB (see maybe_arm_encryption): at-rest
    encryption is ONE feature that arms together. Arming files while the DB stays plaintext (driver
    missing) would create a split state where the vault can be LOCKED while the plaintext DB keeps
    serving — and then artifact writes would silently downgrade to plaintext (no DatabaseLocked to
    503-gate them). Keeping the two in lockstep means a locked vault always fails closed via the DB
    path before any artifact write/read is reached."""
    if os.getenv(_DISABLE_ENV) == "1":
        return False
    if secrets.file_encryption_enabled():
        return False
    import src.database as _db
    if _db._cipher is None:
        log.warning("sqlcipher3 driver not installed — NOT arming artifact encryption; files stay plaintext")
        return False
    secrets.enable_file_encryption()   # writes the stable file salt; requires the verifier
    log.info("Artifact/audit at-rest encryption armed (Fernet) — existing files migrate on the sweep.")
    return True


def arm_and_prime() -> None:
    """Encrypt-by-default: once a VALIDATED passphrase is in effect, arm encryption (unless opted
    out / driver missing) and prime the DB + file keys so the bootstrap's init_db migrates the store
    and the artifact sweep can run."""
    if not secrets.secret_available():
        return
    maybe_arm_encryption()
    secrets.set_db_key()
    maybe_arm_file_encryption()
    secrets.set_file_key()


async def boot_database(app, *, allow_headless: bool = True) -> None:
    """The boot DB sequence, factored out of the lifespan so it is testable. When allow_headless is
    True, establish the vault from HANNIBAL_SECRET and arm encryption; then bootstrap if the DB is
    reachable, else stay locked (data routes 503 until unlock). A bootstrap/migration failure
    degrades to locked rather than crashing startup. (allow_headless is passed False under pytest so
    the suite never auto-creates a vault or arms encryption, while init_db still runs.)"""
    if allow_headless:
        establish_headless_vault()
        arm_and_prime()
    if can_bootstrap():
        try:
            await post_unlock_bootstrap(app)
        except Exception:
            log.error("DB bootstrap failed — starting locked; data routes return 503 until unlock",
                      exc_info=True)
    else:
        log.warning("Vault is locked — database access returns 503 until the operator unlocks")


# ── Destructive vault reset (wipe everything the vault protects) ───────────────────────────────
def _shred_unlink(path: Path) -> None:
    """Best-effort overwrite-then-unlink of ONE file. Secure erase is unreliable on WSL/9p/CoW
    filesystems (a write may land in a fresh block, leaving the original recoverable), so this is
    defense-in-depth only — the unlink (deletion) is the real control. Never raises for a missing
    file; a failed overwrite still proceeds to unlink."""
    try:
        if path.is_file() and not path.is_symlink():
            length = path.stat().st_size
            if length:
                with open(path, "r+b", buffering=0) as fh:
                    fh.write(os.urandom(length))
                    fh.flush()
                    os.fsync(fh.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


def wipe_vault_files() -> dict:
    """DESTRUCTIVE: delete the encrypted DB + all its siblings, the salts/markers, the DEK key-wrap +
    verifier, and all engagement artifacts/screenshots + the audit log. KEEPS config.yaml,
    command_post_certs/ (CP mTLS trust) and data/api_token (keeps the current session authed).
    Returns {"deleted": [...], "failed": [...]}. Blocking — call via asyncio.to_thread.

    Ordering is load-bearing: the orphan-guard files the unlock route checks (credentials.json.enc,
    llm_key.enc, .db_salt) AND the DEK key-wrap are removed BEFORE the verifier (.vault_check), and
    the verifier is removed LAST and ONLY if every orphan guard actually went — otherwise a fresh
    first-run CREATE would trip the settings 409 orphan guard and brick the vault. Paths come from
    module attrs, anchored to the repo root (never hardcoded), so the DB's siblings and the .pre-
    encrypt.bak plaintext copy are all captured. shred-then-unlink is best-effort; do not over-promise
    secure erase."""
    import shutil

    from src.database import anchor_path
    from src.osint import breach
    from src.safeguards import llm_secret as _llm
    from src.safeguards import secrets as _secrets

    deleted: list[str] = []
    failed: list[str] = []

    def _anchor(p) -> Path:
        # Relative module attrs (./data/...) resolve to the repo root; an absolute (test-redirected)
        # path is honored as-is — same rule as init_db, so a restart from any CWD hits the same files.
        return Path(anchor_path(str(p)))

    def _rm(path: Path, label: str) -> bool:
        """Delete one file. Returns True when the path is gone afterwards (or never existed)."""
        try:
            if path.exists() or path.is_symlink():
                _shred_unlink(path)
                deleted.append(label)
            return not (path.exists() or path.is_symlink())
        except OSError:
            failed.append(label)
            return False

    def _rm_tree(path: Path, label: str) -> None:
        if not path.exists():
            return
        for sub in path.rglob("*"):
            if sub.is_file():
                try:
                    _shred_unlink(sub)
                except OSError:
                    pass
        shutil.rmtree(path, ignore_errors=True)
        (deleted if not path.exists() else failed).append(label)

    cfg = load_config()

    # 1) DB + every sibling (repo-root-anchored; the DB lives at the repo root, NOT under data/). The
    #    .pre-encrypt.bak is a COMPLETE plaintext copy of the whole store — missing it would leave
    #    plaintext after a "total wipe", so it is deleted explicitly here.
    db = anchor_path(cfg.database.path)
    for suffix in ("", "-wal", "-shm", "-journal", ".enc.tmp", ".rekey.bak", ".pre-encrypt.bak"):
        _rm(Path(db + suffix), Path(db).name + suffix)

    # 2) Orphan-guard files + the DEK key-wrap + the other salts/markers — all BEFORE the verifier.
    guard_ok = True
    guard_ok &= _rm(_anchor(_secrets._DB_SALT), "data/.db_salt")
    guard_ok &= _rm(_anchor(_llm._STORE), "data/llm_key.enc")
    guard_ok &= _rm(_anchor(breach._CREDS_ENC), "data/credentials.json.enc")
    _rm(_anchor(breach._CREDS_FILE), "data/credentials.json")      # legacy plaintext creds, if any
    _rm(_anchor(_secrets._KEYS), "data/.vault_keys")
    _rm(_anchor(_secrets._FILE_SALT), "data/.file_salt")
    _rm(_anchor(_SWEEP_MARKER), "data/.artifacts_encrypted")

    # 3) Artifact trees + the audit log.
    _rm_tree(_anchor("data/engagements"), "data/engagements")
    _rm_tree(_anchor("data/screenshots"), "data/screenshots")
    _rm(Path(anchor_path(cfg.audit.log_file)), "audit.log")

    # 4) Verifier LAST — and only if the orphan guards are gone, so a fresh first-run CREATE is never
    #    blocked by the settings 409 orphan guard.
    if guard_ok:
        _rm(_anchor(_secrets._VERIFIER), "data/.vault_check")
    else:
        failed.append("data/.vault_check (kept — an orphan-guard file survived)")

    return {"deleted": deleted, "failed": failed}
