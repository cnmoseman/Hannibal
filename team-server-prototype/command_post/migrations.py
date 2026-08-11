"""Idempotent schema-migration runner for the Command Post.

The docker-entrypoint-initdb.d SQL only runs on a FRESH pgdata volume, so a new
migration (`005_assignments.sql`, and every one after it) never reaches an
already-initialized stack — today it has to be applied by hand
(`docker compose exec postgres psql ... < infra/postgres/00X.sql`). This runner
closes that gap: on boot it applies any `infra/postgres/NNN_*.sql` the DB has not
recorded yet, in lexical order, tracked in a `schema_migrations` table.

Every migration is written idempotently (CREATE TABLE IF NOT EXISTS,
INSERT ... ON CONFLICT DO NOTHING), so re-applying one — e.g. on a fresh volume
where initdb already ran it, or on a legacy volume that predates the tracking
table (which re-runs ALL of them) — is a harmless no-op that simply gets recorded,
and subsequent boots skip it. Idempotency is a HARD REQUIREMENT of this design, not
a nicety; see PgStore.apply_migrations for the full contract (including that a
migration runs inside one transaction, so a non-transactional statement like CREATE
INDEX CONCURRENTLY is not expressible here).

DISCOVERY + PENDING are pure/stdlib (unit-tested here); PgStore.apply_migrations
does the transactional apply + record against Postgres (covered by the docker e2e,
like the rest of PgStore).
"""

from __future__ import annotations

import os
from pathlib import Path


def migrations_dir() -> Path:
    """Where the migration SQL lives: `infra/postgres` at the prototype root, a sibling
    of this package. The app image COPYs the whole tree, so the path is identical in
    the container; COMMAND_POST_MIGRATIONS_DIR overrides it for other layouts."""
    override = os.environ.get("COMMAND_POST_MIGRATIONS_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parent.parent / "infra" / "postgres"


def discover_migrations(directory: str | os.PathLike) -> list[str]:
    """The `*.sql` migration filenames in `directory`, in apply (lexical) order. A
    missing directory yields no migrations rather than raising, so a misconfigured
    path degrades to 'nothing to do' instead of crashing boot."""
    d = Path(directory)
    if not d.is_dir():
        return []
    return sorted(p.name for p in d.iterdir() if p.is_file() and p.suffix == ".sql")


def pending_migrations(available: list[str], applied: set[str]) -> list[str]:
    """The migrations to run now: every available one not already recorded, preserving
    the (already-sorted) available order so they apply oldest-first."""
    return [m for m in available if m not in applied]
