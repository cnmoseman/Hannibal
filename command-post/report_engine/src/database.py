"""CP adapter-backed shim for HC's ``src.database`` (Surus command log only).

``report_full._surus_commands`` (try-wrapped) is the ONLY report-path consumer::

    from src.database import get_conn
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT command, target, timestamp FROM audit_log "
            "WHERE engagement_id=? AND event_type='executed' "
            "AND agent_name LIKE 'surus%' ORDER BY timestamp ASC, id ASC",
            (engagement_id,)).fetchall()
    return [dict(r) for r in rows]

To keep the Surus report FULLY FAITHFUL (its Commands sub-section), this backs
``audit_log`` onto the Command Post's own ``operator_audit`` for the engagement
bound by :func:`report_engine.adapter.report_context`. We materialise the bound
engagement's audit rows into a throwaway in-memory SQLite ``audit_log`` table with
the columns HC's query names, then let HC's *unmodified* SQL run against it — so
the ``event_type='executed'`` + ``agent_name LIKE 'surus%'`` filter and ordering
are applied verbatim, and ``dict(r)`` yields ``{command, target, timestamp}``.

With nothing bound (or on any store error) the table is empty, so ``_surus_commands``
returns [] and the Surus report renders with an empty Commands sub-section — the
degrade-to-empty path.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager

from report_engine import adapter


@contextmanager
def get_conn():
    """A read-only in-memory SQLite whose ``audit_log`` table is seeded from the
    Command Post's per-operator audit for the bound engagement. Closed on exit."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE audit_log ("
        " id INTEGER, engagement_id TEXT, event_type TEXT, agent_name TEXT,"
        " command TEXT, target TEXT, output TEXT, timestamp TEXT)"
    )
    ctx = adapter.current()
    store = ctx.store if ctx is not None else None
    eng_id = ctx.engagement_id if ctx is not None else ""
    if store is not None and eng_id:
        try:
            rows = store.operator_audit_for(eng_id)
        except Exception:
            rows = []
        for r in rows:
            conn.execute(
                "INSERT INTO audit_log "
                "(id, engagement_id, event_type, agent_name, command, target, output, timestamp) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (r.get("seq"), r.get("engagement_id"), r.get("event_type"),
                 r.get("agent_name"), r.get("command"), r.get("target"),
                 r.get("output"), r.get("ts")))
        conn.commit()
    try:
        yield conn
    finally:
        conn.close()
