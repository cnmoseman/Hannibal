"""Command Post server — aggregate-first team hub for Hannibal.

Thin FastAPI wiring over the pure `core/` package. The server never runs
offensive tools: operators push append-only findings (data only), the server
dedupes/reconciles across operators and serves a live dashboard.

Importing this package must NOT require a Postgres driver — `db.py` keeps all
driver imports lazy so tests and dev can import the app with nothing installed.
"""

from .app import create_app, app

__all__ = ["create_app", "app"]
