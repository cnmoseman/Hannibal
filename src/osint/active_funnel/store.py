"""Persist a Funnel to SQLite so the Active dashboard survives reloads and the operator
can leave and resume mid-funnel. Full upsert: the in-memory funnel is the source of
truth and each save reconciles the rows for its engagement.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage, pipeline_stage


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def save_funnel(funnel: Funnel, conn: Optional[sqlite3.Connection] = None) -> None:
    def _run(c: sqlite3.Connection) -> None:
        c.execute(
            "INSERT INTO active_funnel_state (engagement_id, stealth_profile, score_threshold, "
            "total_requests, total_blocks, updated_at) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(engagement_id) DO UPDATE SET "
            "stealth_profile=excluded.stealth_profile, score_threshold=excluded.score_threshold, "
            "total_requests=excluded.total_requests, total_blocks=excluded.total_blocks, "
            "updated_at=excluded.updated_at",
            (funnel.engagement_id, funnel.stealth_profile, funnel.score_threshold,
             funnel.total_requests, funnel.total_blocks, _now()),
        )
        for n in funnel.nodes.values():
            c.execute(
                "INSERT INTO active_funnel_nodes "
                "(engagement_id, value, ntype, stage, selected, eliminated_stage, "
                " eliminated_reason, data_json, updated_at) VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(engagement_id, value) DO UPDATE SET "
                "stage=excluded.stage, selected=excluded.selected, "
                "eliminated_stage=excluded.eliminated_stage, "
                "eliminated_reason=excluded.eliminated_reason, "
                "data_json=excluded.data_json, updated_at=excluded.updated_at",
                (funnel.engagement_id, n.value, n.ntype.value, n.stage.value,
                 1 if n.selected else 0,
                 n.eliminated_stage.value if n.eliminated_stage else None,
                 n.eliminated_reason, json.dumps(n.data), _now()),
            )

    if conn is not None:
        _run(conn)
    else:
        from src.database import get_conn
        with get_conn() as c:
            _run(c)


def load_funnel(engagement_id: str, conn: Optional[sqlite3.Connection] = None) -> Funnel:
    """Rebuild the funnel for an engagement. Returns an empty (unseeded) funnel with
    default config when nothing has been persisted yet."""
    def _run(c: sqlite3.Connection) -> Funnel:
        state = c.execute(
            "SELECT stealth_profile, score_threshold, total_requests, total_blocks "
            "FROM active_funnel_state WHERE engagement_id=?",
            (engagement_id,),
        ).fetchone()
        funnel = Funnel(engagement_id)
        if state is not None:
            funnel.stealth_profile = state["stealth_profile"]
            funnel.score_threshold = state["score_threshold"]
            funnel.total_requests = state["total_requests"] or 0
            funnel.total_blocks = state["total_blocks"] or 0
        rows = c.execute(
            "SELECT value, ntype, stage, selected, eliminated_stage, eliminated_reason, "
            "data_json FROM active_funnel_nodes WHERE engagement_id=?",
            (engagement_id,),
        ).fetchall()
        for r in rows:
            try:
                data = json.loads(r["data_json"]) if r["data_json"] else {}
            except (ValueError, TypeError):
                data = {}
            # Clamp any node persisted at the retired DEEP/PORTS stages back onto SELECT.
            funnel.nodes[r["value"]] = Node(
                value=r["value"], ntype=NodeType(r["ntype"]),
                stage=pipeline_stage(Stage(r["stage"])),
                selected=bool(r["selected"]),
                eliminated_stage=pipeline_stage(Stage(r["eliminated_stage"])) if r["eliminated_stage"] else None,
                eliminated_reason=r["eliminated_reason"] or "", data=data,
            )
        return funnel

    if conn is not None:
        return _run(conn)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c)
