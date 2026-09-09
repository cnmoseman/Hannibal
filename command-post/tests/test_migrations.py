"""Schema-migration runner — the pure discovery/pending logic and path resolution.
The transactional apply against Postgres (PgStore.apply_migrations) is exercised by
the docker e2e, like the rest of PgStore."""

from __future__ import annotations

from command_post import migrations as M


def test_discover_lists_sql_in_lexical_order(tmp_path):
    (tmp_path / "003_c.sql").write_text("")
    (tmp_path / "001_a.sql").write_text("")
    (tmp_path / "002_b.sql").write_text("")
    (tmp_path / "notes.txt").write_text("")   # non-.sql ignored
    (tmp_path / "sub").mkdir()                 # directories ignored
    assert M.discover_migrations(tmp_path) == ["001_a.sql", "002_b.sql", "003_c.sql"]


def test_discover_missing_dir_is_empty():
    # A misconfigured path degrades to "nothing to do", never a boot crash.
    assert M.discover_migrations("/no/such/dir/anywhere") == []


def test_pending_excludes_applied_preserving_order():
    avail = ["001.sql", "002.sql", "003.sql"]
    assert M.pending_migrations(avail, {"001.sql", "003.sql"}) == ["002.sql"]
    assert M.pending_migrations(avail, set()) == avail       # none applied -> all, in order
    assert M.pending_migrations(avail, set(avail)) == []     # all applied -> none


def test_migrations_dir_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("COMMAND_POST_MIGRATIONS_DIR", str(tmp_path))
    assert M.migrations_dir() == tmp_path


def test_real_migrations_dir_resolves_to_infra_postgres(monkeypatch):
    # The default path (relative to the package) must find the ACTUAL migrations so the
    # runner works both in dev and in the COPY-. container image.
    monkeypatch.delenv("COMMAND_POST_MIGRATIONS_DIR", raising=False)
    names = M.discover_migrations(M.migrations_dir())
    assert "001_schema.sql" in names and "005_assignments.sql" in names
    assert names == sorted(names)             # already in apply order


def test_migration_010_operator_cert_keys_discovered(monkeypatch):
    # Phase-2 H1 fix: the enrolled operator->key anchor cache (migration 010) must be picked
    # up by the runner, in apply order. Its SQL is idempotent (CREATE TABLE/INDEX IF NOT
    # EXISTS), so a re-apply on a fresh or legacy volume is a harmless no-op.
    monkeypatch.delenv("COMMAND_POST_MIGRATIONS_DIR", raising=False)
    names = M.discover_migrations(M.migrations_dir())
    assert "010_operator_cert_keys.sql" in names
    assert names == sorted(names)


def test_migration_013_presence_and_assignment_depth_discovered(monkeypatch):
    # ITEM 9: the presence + assignment-depth migration (013) is picked up by the runner, in
    # apply order, and pending ordering is preserved. Its SQL is idempotent (CREATE TABLE/INDEX IF
    # NOT EXISTS + ALTER TABLE ADD COLUMN IF NOT EXISTS), so a re-apply on a legacy volume is a no-op.
    monkeypatch.delenv("COMMAND_POST_MIGRATIONS_DIR", raising=False)
    names = M.discover_migrations(M.migrations_dir())
    assert "013_presence_and_assignment_depth.sql" in names
    assert names == sorted(names)
    # 013 is pending exactly when everything else is already applied. Order-independent so a
    # newer tail migration (e.g. 014) does not break this — set-difference, not names[:-1].
    applied_except_013 = set(names) - {"013_presence_and_assignment_depth.sql"}
    assert M.pending_migrations(names, applied_except_013) == ["013_presence_and_assignment_depth.sql"]


def test_migration_014_engagement_sync_policy_discovered(monkeypatch):
    # 014 (engagement_sync_policy, the lead-controlled per-engagement sync mode) is picked up by
    # the runner and pending exactly when everything else is applied. Idempotent (CREATE TABLE IF
    # NOT EXISTS), single-transaction, so a re-apply on a legacy volume is a no-op.
    monkeypatch.delenv("COMMAND_POST_MIGRATIONS_DIR", raising=False)
    names = M.discover_migrations(M.migrations_dir())
    assert "014_engagement_sync_policy.sql" in names
    assert names == sorted(names)
    applied_except_014 = set(names) - {"014_engagement_sync_policy.sql"}
    assert M.pending_migrations(names, applied_except_014) == ["014_engagement_sync_policy.sql"]
