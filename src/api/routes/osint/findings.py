"""OSINT API — attack-surface score and manual findings CRUD."""
from __future__ import annotations

import json

from fastapi import HTTPException
from pydantic import BaseModel

from src.database import get_conn
from src.api.routes.report_common import _now
from ._router import router


class FindingRequest(BaseModel):
    source: str
    finding_type: str
    title: str
    data: dict


@router.get("/score/{engagement_id}")
async def attack_surface_score(engagement_id: str):
    """The engagement's attack-surface leaderboard (persisted after each scan)."""
    from src.scoring.persist import load_surface
    return load_surface(engagement_id)


@router.get("/findings/{engagement_id}")
async def list_findings(engagement_id: str):
    """List all OSINT findings for an engagement."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM osint_findings WHERE engagement_id=? AND source NOT IN ('asset_score','initial_access') "
            "ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
    findings = []
    for r in rows:
        d = dict(r)
        try:
            d["data"] = json.loads(d.pop("data_json"))
        except (ValueError, TypeError):
            d["data"] = {}
        findings.append(d)
    return findings


@router.post("/findings/{engagement_id}")
async def add_finding(engagement_id: str, body: FindingRequest):
    """Save a manual OSINT finding."""
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Engagement not found")
        conn.execute(
            "INSERT INTO osint_findings (engagement_id, source, finding_type, title, data_json, created_at) VALUES (?,?,?,?,?,?)",
            (engagement_id, body.source, body.finding_type, body.title, json.dumps(body.data), _now()),
        )
        finding_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    return {"id": finding_id}


@router.delete("/findings/{engagement_id}/{finding_id}")
async def delete_finding(engagement_id: str, finding_id: int):
    """Delete a specific OSINT finding."""
    with get_conn() as conn:
        cur = conn.execute(
            "DELETE FROM osint_findings WHERE id=? AND engagement_id=?",
            (finding_id, engagement_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Finding not found")
    return {"deleted": finding_id}
