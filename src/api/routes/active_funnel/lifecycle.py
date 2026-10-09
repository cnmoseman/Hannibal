"""Active-funnel lifecycle + operator toggles — the stage-commands reference, state
read, passive seed / manual add-targets, egress IP, footprint estimate, bulk select,
and the stealth-profile config."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from fastapi import HTTPException

from src.database import get_conn
from src.osint.active_funnel import PROFILES, Stage, estimate_seconds, get_profile
from src.osint.active_funnel.scope import ScopeGate
from src.osint.active_funnel.seed import surface_from_events, surface_from_lines
from src.osint.active_funnel.store import load_funnel, save_funnel
from src.safeguards.redact import clean_error

from ._common import (
    _REQ_PER_HOST,
    AddTargetsRequest,
    BulkSelectRequest,
    ConfigRequest,
    _require_engagement,
    _state_dict,
)
from ._router import router

log = logging.getLogger(__name__)

@router.get("/commands")
async def funnel_commands(profile: str = "polite"):
    """The exact command/tool each funnel stage runs under `profile` — for the Codex, assembled
    from the real runner flag constants so it can't drift from what actually executes. Static
    (no engagement); declared before /{engagement_id} so the literal path wins the match."""
    from src.osint.active_funnel.commands import stage_commands
    prof = get_profile(profile)
    return {"profile": prof.name, "profiles": list(PROFILES),
            "stages": stage_commands(prof.name)}


@router.get("/{engagement_id}")
async def get_funnel(engagement_id: str):
    """Current funnel state for the dashboard."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    return _state_dict(funnel)


@router.post("/{engagement_id}/seed")
async def seed_funnel(engagement_id: str):
    """Pull hosts + IPs from the engagement's completed passive runs into the funnel.
    Out-of-scope discoveries are recorded but eliminated up front — never touched."""
    try:
        with get_conn() as conn:
            eng = conn.execute("SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)).fetchone()
            if not eng:
                raise HTTPException(status_code=404, detail="Engagement not found")
            rows = conn.execute(
                "SELECT target, findings_json FROM osint_runs WHERE engagement_id=? AND status='complete' "
                "AND mode IN ('passive','both') AND findings_json IS NOT NULL ORDER BY id DESC LIMIT 5",
                (engagement_id,),
            ).fetchall()
            hosts: set[str] = set()
            ips: set[str] = set()
            private_ips: set[str] = set()
            target = rows[0]["target"] if rows else ""
            for r in rows:
                try:
                    events = json.loads(r["findings_json"])
                except (ValueError, TypeError):
                    continue
                h, i, p = surface_from_events(events)
                hosts.update(h)
                ips.update(i)
                private_ips.update(p)
            if not rows:
                # Nothing to seed from — a clear message beats an empty funnel the operator
                # can't explain ("I ran a passive scan, why is it empty?").
                raise HTTPException(status_code=400,
                                    detail="No completed passive run found for this engagement. Run a passive OSINT scan first.")
            funnel = load_funnel(engagement_id, conn=conn)
            added = funnel.seed(sorted(hosts), sorted(ips))
            # Scope gate: eliminate out-of-scope nodes at seed so the funnel never touches them.
            gate = ScopeGate.from_engagement(eng["scope_json"], target)
            out_of_scope = 0
            for n in funnel.nodes.values():
                if n.alive and n.stage == Stage.SEED and not gate.allows(n.value):
                    n.eliminate(Stage.SEED, "out of scope")
                    out_of_scope += 1
            save_funnel(funnel, conn=conn)
        return {"added": added, "out_of_scope": out_of_scope, "scope_enforced": gate.enforced,
                "private_ips": len(private_ips), "total": len(funnel.nodes), **_state_dict(funnel)}
    except HTTPException:
        raise
    except Exception as exc:
        # Surface the real cause: log the full traceback server-side and return a
        # readable reason instead of an opaque 500 the operator can't act on.
        log.exception("seed_funnel failed for engagement %s", engagement_id)
        raise HTTPException(status_code=500, detail=f"seed failed: {type(exc).__name__}: {clean_error(exc, 200)}")


@router.post("/{engagement_id}/add-targets")
async def add_targets(engagement_id: str, body: AddTargetsRequest):
    """Manually inject a pasted/dropped list of hosts + IPs into the engagement.

    Populates BOTH surfaces in one action: records them in the OSINT inventory (a
    'manual' run, so they show in the full report) AND seeds the Active funnel
    cohort so they enter the staged scan. Out-of-scope entries are eliminated up
    front exactly like a passive seed — never touched."""
    hosts, ips, invalid, private = surface_from_lines(body.text)
    if not hosts and not ips:
        if private:
            raise HTTPException(status_code=400,
                                detail=f"Only private / non-routable IPs found ({len(private)}). These are excluded "
                                       "from scanning. Paste a public host or IP.")
        raise HTTPException(status_code=400,
                            detail="No valid hosts or IPs found. Paste one host or IP per line.")
    ts = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        eng = conn.execute("SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        # 1) OSINT inventory: a completed 'manual' run so the report surfaces these.
        event = {"check": "manual_import",
                 "data": {"hosts": hosts, "ips": ips, "count": len(hosts) + len(ips)}}
        conn.execute(
            "INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, started_at, finished_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (engagement_id, (hosts or ips)[0], "manual", "complete", json.dumps([event]), ts, ts),
        )
        # 2) Seed the funnel + scope gate (same treatment as a passive seed).
        funnel = load_funnel(engagement_id, conn=conn)
        added = funnel.seed(hosts, ips)
        gate = ScopeGate.from_engagement(eng["scope_json"], (hosts or ips)[0])
        out_of_scope = 0
        for n in funnel.nodes.values():
            if n.alive and n.stage == Stage.SEED and not gate.allows(n.value):
                n.eliminate(Stage.SEED, "out of scope")
                out_of_scope += 1
        save_funnel(funnel, conn=conn)
    return {"added": added, "hosts": len(hosts), "ips": len(ips), "invalid": invalid,
            "out_of_scope": out_of_scope, "scope_enforced": gate.enforced,
            "private_ips": len(private), "total": len(funnel.nodes), **_state_dict(funnel)}


@router.get("/{engagement_id}/egress")
async def egress(engagement_id: str):
    """The egress IP the target will see (best-effort) — so the operator knows their
    footprint's source address before going loud."""
    from src.osint import http_client
    try:
        async with http_client.async_client() as client:
            r = await client.get("https://api.ipify.org?format=json", timeout=8.0)
            return {"ip": r.json().get("ip", "")}
    except Exception:
        return {"ip": ""}


@router.get("/{engagement_id}/estimate")
async def estimate(engagement_id: str, stage: str):
    """Footprint estimate for a (loud) stage: how many hosts, requests, and seconds it
    will take under the current stealth profile — shown before the operator confirms."""
    try:
        st = Stage(stage)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"unknown stage: {stage}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    hosts = len(funnel.ready_for(st))
    per = _REQ_PER_HOST.get(st, 1)
    requests = hosts * per
    profile = get_profile(funnel.stealth_profile)
    return {"stage": st.value, "hosts": hosts, "requests": requests,
            "est_seconds": estimate_seconds(profile, requests, hosts),
            "profile": profile.name}


@router.post("/{engagement_id}/select")
async def bulk_select(engagement_id: str, body: BulkSelectRequest):
    """Set the operator 'selected' (picked) flag on a batch of hosts in one call — the row
    checkbox's shift-click range and select-all. Unknown values are skipped. Returns fresh state."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        for v in body.values:
            node = funnel.nodes.get(v)
            if node is not None:
                node.selected = body.selected
        save_funnel(funnel, conn=conn)
    return _state_dict(funnel)


@router.patch("/{engagement_id}/config")
async def set_config(engagement_id: str, body: ConfigRequest):
    """Set the stealth profile. (The Select stage is hand-pick only — there is no score
    threshold to configure.)"""
    if body.stealth_profile is not None and body.stealth_profile not in PROFILES:
        raise HTTPException(status_code=400,
                            detail=f"unknown profile; choose one of {sorted(PROFILES)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        if body.stealth_profile is not None:
            funnel.stealth_profile = body.stealth_profile
        save_funnel(funnel, conn=conn)
    return _state_dict(funnel)


