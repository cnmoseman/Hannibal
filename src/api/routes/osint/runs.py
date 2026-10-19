"""OSINT API — scan run lifecycle: run/history/diff/queue/breach + deletion."""
from __future__ import annotations

import json
import logging
from typing import Optional

from fastapi import HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, get_conn
from src.osint.runner import run_osint
from src.osint.breach import search_dehashed, search_hibp, MANUAL_LINKS
from src.api.routes.report_common import _now
from src.api.routes.report_full import _aggregate_findings
from ._common import _SSE_HEADERS, _sse
from ._router import router

log = logging.getLogger(__name__)


class RunRequest(BaseModel):
    engagement_id: str
    target: str
    mode: str = "passive"  # passive | active | both
    darkweb: bool = False  # opt-in Ahmia dark-web mentions search
    # theHarvester `-b` source ids to run this scan (None = registry default set).
    th_sources: Optional[list[str]] = None
    ai_recon: bool = True  # LLM-driven web-search recon (subdomains, creds, people)
    use_serpapi: bool = True  # use SerpAPI if configured, else DDG fallback
    company_name: str = ""  # optional org/brand name to drive AI-Recon people/job searches
    amass: bool = False  # opt-in amass subdomain enum (slow / can hang — off by default)


class QueueStepsRequest(BaseModel):
    engagement_id: str
    steps: list[dict]  # [{command, rationale, technique_id}]


class BreachRequest(BaseModel):
    engagement_id: str
    query: str
    query_type: str = "email"
    sources: list[str] = ["dehashed", "hibp"]


class BreachCheckRequest(BaseModel):
    engagement_id: str
    run_id: Optional[int] = None       # attach results to this scan so they land in the report
    emails: list[str]
    sources: list[str] = ["dehashed"]
    match: str = "exact"               # exact | name


@router.post("/run")
async def run_osint_endpoint(body: RunRequest):
    """Stream OSINT results as Server-Sent Events."""
    if body.mode not in ("passive", "active", "both"):
        raise HTTPException(status_code=400, detail="mode must be passive, active, or both")

    # Verify engagement exists
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM engagements WHERE id=?", (body.engagement_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Engagement not found")

        # Create run record
        conn.execute(
            "INSERT INTO osint_runs (engagement_id, target, mode, status, started_at) VALUES (?,?,?,?,?)",
            (body.engagement_id, body.target, body.mode, "running", _now()),
        )
        run_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    async def event_stream():
        all_findings: list[dict] = []
        next_steps: list[dict] = []

        async for event in run_osint(body.target, body.mode, body.engagement_id,
                                     darkweb=body.darkweb, th_sources=body.th_sources,
                                     ai_recon=body.ai_recon, use_serpapi=body.use_serpapi,
                                     company_name=body.company_name, amass=body.amass):
            etype = event.get("type")
            if etype == "done":
                event = {**event, "run_id": run_id}   # client needs it for the breach-check step
            yield _sse(event)

            if etype == "finding":
                all_findings.append(event)
            elif etype == "next_steps":
                next_steps = event.get("steps", [])
            elif etype == "done":
                with get_conn() as conn:
                    conn.execute(
                        "UPDATE osint_runs SET status=?, findings_json=?, next_steps_json=?, finished_at=? WHERE id=?",
                        ("complete", json.dumps(all_findings), json.dumps(next_steps), _now(), run_id),
                    )
                # Re-score the attack surface across all of the engagement's runs
                # (best-effort — never sink the scan on a scoring error). Run the EASM
                # surface probe first (takeover/TLS/headers/login/… → scorer signals),
                # awaited here in the loop, then merged into the score.
                from src.scoring.persist import rescore_engagement
                probe: dict = {}
                try:
                    from src.scoring.surface_probe import probe_engagement_surface
                    probe = await probe_engagement_surface(body.engagement_id)
                except Exception:
                    log.warning("surface probe failed", exc_info=True)
                rescore_engagement(body.engagement_id, extra=probe)
                # Refresh the intel RAG index with the new findings/commands (background,
                # best-effort — never sink the scan on an indexing error).
                try:
                    from src.rag.store import schedule_reindex
                    schedule_reindex(body.engagement_id)
                except Exception:
                    log.warning("intel reindex trigger failed for %s", body.engagement_id, exc_info=True)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )


@router.post("/breach-check")
async def osint_breach_check(body: BreachCheckRequest):
    """Look the operator-selected discovered emails up against Dehashed/HIBP with the
    chosen match mode, and (if run_id given) attach the result to that scan so it shows
    in the report's Breached Credentials section."""
    from src.osint.breach import breach_check_emails
    if not body.emails:
        raise HTTPException(status_code=400, detail="no emails selected")
    match = body.match if body.match in ("exact", "name") else "exact"
    data = await breach_check_emails(body.emails, body.sources, match=match)

    if body.run_id:
        with get_conn() as conn:
            row = conn.execute("SELECT findings_json FROM osint_runs WHERE id=? AND engagement_id=?",
                               (body.run_id, body.engagement_id)).fetchone()
            if row:
                try:
                    fs = json.loads(row["findings_json"] or "[]")
                except (ValueError, TypeError):
                    fs = []
                fs = [f for f in fs if not (isinstance(f, dict) and f.get("check") == "breach_creds")]
                fs.append({"type": "finding", "source": "passive", "check": "breach_creds",
                           "status": "ok", "data": data})
                conn.execute("UPDATE osint_runs SET findings_json=? WHERE id=? AND engagement_id=?",
                             (json.dumps(fs), body.run_id, body.engagement_id))
    return data


@router.get("/history/{engagement_id}")
async def osint_history(engagement_id: str):
    with get_conn() as conn:
        rows = conn.execute(
            # Exclude recon-only modes (e.g. attribution): the Scan History lists scans the operator
            # ran, not the recon engine's internal phase rows (whose findings_json isn't scan-shaped).
            f"SELECT * FROM osint_runs WHERE engagement_id=?{EXCLUDE_RECON_REPORT_MODES_SQL} "
            "ORDER BY started_at DESC LIMIT 20",
            (engagement_id,),
        ).fetchall()
    return [dict(r) for r in rows]


@router.get("/diff/{engagement_id}")
async def osint_diff(engagement_id: str, target: str):
    """Compare the two most recent completed scans of `target` and report what
    changed — new/removed subdomains, open ports, web services, lookalikes, emails.
    Turns repeat scans into attack-surface monitoring."""
    with get_conn() as conn:
        rows = conn.execute(
            # Exclude recon-only modes so the diff compares two real passive/manual scans — never an
            # attribution phase row (its events aren't scan-shaped and would diff as an empty surface).
            f"SELECT * FROM osint_runs WHERE engagement_id=? AND target=? AND status='complete'"
            f"{EXCLUDE_RECON_REPORT_MODES_SQL} ORDER BY started_at DESC LIMIT 2",
            (engagement_id, target),
        ).fetchall()
    runs = [dict(r) for r in rows]
    if len(runs) < 2:
        return {"has_previous": False, "target": target}

    cur, prev = _aggregate_findings([runs[0]]), _aggregate_findings([runs[1]])

    def _diff(cur_set: set, prev_set: set) -> dict:
        return {"added": sorted(cur_set - prev_set), "removed": sorted(prev_set - cur_set)}

    def _ports(a: dict) -> set:
        return {f"{p['target']}:{p['port']}" for p in a["ports"]}

    return {
        "has_previous": True,
        "target": target,
        "current_run_id": runs[0]["id"], "previous_run_id": runs[1]["id"],
        "current_at": runs[0].get("finished_at") or runs[0].get("started_at"),
        "previous_at": runs[1].get("finished_at") or runs[1].get("started_at"),
        "subdomains": _diff(set(cur["subs"]), set(prev["subs"])),
        "ports": _diff(_ports(cur), _ports(prev)),
        "web": _diff({w["url"] for w in cur["web"]}, {w["url"] for w in prev["web"]}),
        "lookalikes": _diff({r["domain"] for r in cur["lookalikes"]}, {r["domain"] for r in prev["lookalikes"]}),
        "emails": _diff(set(cur["emails"]), set(prev["emails"])),
    }


@router.post("/queue-steps")
async def queue_steps(body: QueueStepsRequest):
    """Push suggested OSINT next-steps into the pending_commands queue."""
    if not body.steps:
        raise HTTPException(status_code=400, detail="No steps provided")

    with get_conn() as conn:
        row = conn.execute("SELECT id FROM engagements WHERE id=?", (body.engagement_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Engagement not found")

        ts = _now()
        for step in body.steps:
            cmd = step.get("command", "").strip()
            if not cmd:
                continue
            conn.execute(
                "INSERT INTO pending_commands (engagement_id, agent_name, command, rationale, status, created_at) VALUES (?,?,?,?,?,?)",
                (body.engagement_id, "osint", cmd, step.get("rationale", ""), "pending", ts),
            )

    return {"queued": len(body.steps)}


@router.post("/breach")
async def breach_lookup(body: BreachRequest):
    """Look up breach data via Dehashed and/or HIBP."""
    result: dict = {"dehashed": None, "hibp": None, "manual_links": []}

    if "dehashed" in body.sources:
        dh = await search_dehashed(body.query, body.query_type)
        result["dehashed"] = dh
        if not dh.get("configured"):
            result["manual_links"].append({"label": "Dehashed", "url": dh.get("manual_link", "")})

    if "hibp" in body.sources:
        hibp = await search_hibp(body.query)
        result["hibp"] = hibp
        if not hibp.get("configured"):
            result["manual_links"].append({"label": "Have I Been Pwned", "url": hibp.get("manual_link", "")})

    result["manual_links"].append(
        {"label": "IntelX", "url": MANUAL_LINKS["intelx"].format(query=body.query)}
    )
    result["manual_links"].append(
        {"label": "BreachDirectory", "url": MANUAL_LINKS["breachdirectory"]}
    )

    return result


@router.delete("/run/{run_id}")
async def osint_delete_run(run_id: int, engagement_id: str = Query(...)):
    """Delete a scan run (and therefore its report) from the engagement history.
    Removes the scan's findings so a fresh scan starts clean. Scoped to the owning
    engagement so a wrong/guessed run_id can't destroy another engagement's scan
    (mirrors the delete-finding guard)."""
    with get_conn() as conn:
        cur = conn.execute(
            "DELETE FROM osint_runs WHERE id=? AND engagement_id=?",
            (run_id, engagement_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Scan not found")
    return {"deleted": run_id}
