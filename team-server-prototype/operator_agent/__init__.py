"""Operator sync agent — reads the local Hannibal SQLite findings and pushes DATA ONLY to the
Command Post over mTLS, aggregate-first and one-way.

The agent is deliberately thin: `sync.read_findings` derives `core.Finding` objects from the local
`findings` table (the same table `src/findings_store.py` writes), and `client.PushClient` ships them
in idempotent batches while keeping a local pull cursor. All identity/dedup logic lives in `core/`;
the agent only moves bytes. sqlite3 and httpx are imported lazily so importing this package (for
tests, or the compose scaffolding) never requires a DB file or the httpx wheel.
"""
from __future__ import annotations

from operator_agent.client import PullPage, PushClient, PushResult
from operator_agent.sync import AgentConfig, CursorStore, SyncAgent, read_findings, run_once

__all__ = [
    "AgentConfig", "CursorStore", "SyncAgent", "read_findings", "run_once",
    "PushClient", "PushResult", "PullPage",
]
