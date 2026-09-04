"""Read-only local mirror of the Command Post's merged cross-operator findings.

The PULL half of the bidirectional Team Findings sync: when an operator pulls, the CP's
aggregated findings for an engagement they are enrolled in are written here so their Hannibal
can SHOW what teammates found (with reported_by attribution + withdrawal state).

This module is deliberately SEPARATE from ``findings_store`` and shares nothing with it — no
``_fp``, no ``list_findings``, no reports, no RAG, and critically NOT the push read path
(``sync.run_once`` -> ``findings_store.list_findings`` over the ``findings`` table). Because a
pulled teammate finding lives in a different table the push path never SELECTs, it can never be
re-pushed under this operator's cert, so attribution-forgery (forging this operator into another
operator's ``reported_by``) is STRUCTURALLY impossible, not merely filtered.

The row set for an engagement is fully REPLACED on each pull (DELETE + INSERT in one
transaction): a fingerprint the CP hard-purged vanishes, and a fingerprint the CP withdrew
arrives marked ``withdrawn`` — so a retraction is honored, never resurrected.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timezone

from src.database import get_conn

# Columns written for each mirror row, in INSERT order.
_COLS = ("engagement_id", "fingerprint", "source", "severity", "title", "asset",
         "reported_by_json", "first_seen", "last_seen", "promoted", "withdrawn",
         "withdrawn_by_json", "lead_withdrawn", "withdrawn_reason", "data_json", "pulled_at")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def _conn_ctx(conn):
    """Use the caller's connection (they own the transaction) or open our own (commits on
    exit via get_conn). Keeps replace_engagement atomic on a SINGLE connection either way."""
    if conn is not None:
        yield conn
    else:
        with get_conn() as c:
            yield c


def _row_params(engagement_id: str, row: dict, pulled_at: str) -> tuple:
    """Map a mapper row (native lists + a pre-serialized data_json string) to INSERT params.

    reported_by / withdrawn_by are JSON-encoded here; data_json is passed through verbatim (the
    mapper already serialized it once, size-guarded). engagement_id is forced from the pull's
    argument, never trusted from the row, so a row can't land under a foreign engagement."""
    return (
        engagement_id,
        str(row.get("fingerprint") or ""),
        row.get("source") or "",
        row.get("severity") or "info",
        row.get("title") or "",
        row.get("asset") or "",
        json.dumps(row.get("reported_by") or []),
        row.get("first_seen") or "",
        row.get("last_seen") or "",
        1 if row.get("promoted") else 0,
        1 if row.get("withdrawn") else 0,
        json.dumps(row.get("withdrawn_by") or []),
        1 if row.get("lead_withdrawn") else 0,
        row.get("withdrawn_reason") or "",
        row.get("data_json") if isinstance(row.get("data_json"), str) else "{}",
        pulled_at,
    )


def replace_engagement(engagement_id: str, rows: list[dict], conn=None) -> int:
    """Replace this engagement's mirror with ``rows`` (a full snapshot from the CP) in ONE
    transaction: DELETE the engagement's existing mirror rows, then INSERT the snapshot. Rows
    with a blank/missing fingerprint are skipped (the fingerprint is the identity). Returns the
    number of rows stored. Not defensive against a bad engagement_id — the caller (the never-
    raises pull driver) guards that."""
    if not engagement_id:
        return 0
    pulled_at = _now()
    params = [_row_params(engagement_id, r, pulled_at)
              for r in rows if r and r.get("fingerprint")]
    placeholders = "(" + ",".join("?" for _ in _COLS) + ")"
    with _conn_ctx(conn) as c:
        c.execute("DELETE FROM team_findings WHERE engagement_id=?", (engagement_id,))
        if params:
            c.executemany(
                f"INSERT OR REPLACE INTO team_findings ({','.join(_COLS)}) VALUES {placeholders}",
                params)
    return len(params)


def _row_to_dict(r) -> dict:
    """A stored mirror row -> JSON-able dict for the API/UI, shaped like the CP aggregate
    (reported_by/withdrawn_by decoded to lists, data decoded to an object, flags to bools)."""
    def _loads(s, default):
        try:
            v = json.loads(s) if s else default
            return v if isinstance(v, type(default)) else default
        except (ValueError, TypeError):
            return default
    return {
        "engagement_id": r["engagement_id"],
        "fingerprint": r["fingerprint"],
        "source": r["source"] or "",
        "severity": r["severity"] or "info",
        "title": r["title"] or "",
        "asset": r["asset"] or "",
        "reported_by": _loads(r["reported_by_json"], []),
        "first_seen": r["first_seen"] or "",
        "last_seen": r["last_seen"] or "",
        "promoted": bool(r["promoted"]),
        "withdrawn": bool(r["withdrawn"]),
        "withdrawn_by": _loads(r["withdrawn_by_json"], []),
        "lead_withdrawn": bool(r["lead_withdrawn"]),
        "withdrawn_reason": r["withdrawn_reason"] or "",
        "data": _loads(r["data_json"], {}),
        "pulled_at": r["pulled_at"] or "",
    }


def list_team_findings(engagement_id: str, include_withdrawn: bool = False,
                       conn=None) -> list[dict]:
    """The mirrored teammate findings for an engagement, most-severe first. Hides withdrawn
    rows unless include_withdrawn=True (the HC-side chokepoint mirroring the CP), so a retracted
    teammate finding is not shown by default — never resurrected."""
    _rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sql = "SELECT * FROM team_findings WHERE engagement_id=?"
    if not include_withdrawn:
        sql += " AND withdrawn=0"
    with _conn_ctx(conn) as c:
        rows = c.execute(sql, (engagement_id,)).fetchall()
    out = [_row_to_dict(r) for r in rows]
    out.sort(key=lambda d: (_rank.get((d["severity"] or "").lower(), 99),
                            d["asset"], d["fingerprint"]))
    return out
