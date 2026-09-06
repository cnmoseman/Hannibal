"""Active-recon funnel API — seed from passive, advance a stage (SSE stream), and the
operator actions (eliminate / re-include / select / config). Loud stages and their
footprint-estimate gate arrive in a later slice; this exposes the quiet stages.
"""
from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import logging
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Body, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from src.database import get_conn
from src.osint.audit_exec import audit_context
from src.osint.active_funnel import (
    LOUD_STAGES, PROFILES, STAGE_ORDER, Funnel, Stage, estimate_seconds, get_profile,
)
from src.osint.active_funnel.governor import StealthGovernor, visual_threads
from src.osint.active_funnel.scope import ScopeGate
from src.osint.active_funnel.seed import surface_from_events, surface_from_lines
from src.osint.active_funnel.stages import (
    enrich_cve_severity, enrich_version_cves, run_fingerprint, run_liveness, run_resolve,
    run_select, run_shodan, run_takeover, run_visual,
)
from src.osint.active_funnel.scoring import score_node
from src.osint.active_funnel.typer import classify_types
from src.osint.active_funnel.store import load_funnel, save_funnel
from src.osint.active_funnel.xlsx_export import EXPORT_SCOPES, build_workbook, escape_formula, filter_nodes
from src.osint.active_funnel.html_export import build_html
from src.osint.active_funnel.model import NodeType
from src.osint.asn_expand import expand_scope_from_ips
from src.safeguards.scope_gate import Scope, parse_scope, _ip_is_public_routable

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/active-funnel", tags=["active-funnel"])

# Quiet + the pure Select gate advance directly; the loud stages (deep, ports) require
# an explicit confirm (the UI shows a footprint estimate first).
_QUIET = {Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT, Stage.SELECT}
# Rough requests-per-host per stage, for the time/footprint estimate. The quiet HTTP
# stages are ~1 contact/host (the batched httpx pass); Fingerprint reuses that data but
# keep 2 for the per-host fallback; the loud stages are heavier. Select/Seed do no network.
_REQ_PER_HOST = {
    Stage.RESOLVE: 1, Stage.LIVENESS: 1, Stage.VISUAL: 1, Stage.FINGERPRINT: 2,
}


class ConfigRequest(BaseModel):
    stealth_profile: str | None = None


class AdvanceRequest(BaseModel):
    stage: str            # resolve | liveness | visual | fingerprint | select | deep | ports
    confirm: bool = False  # required for the loud stages (deep, ports)
    rerun: bool = False    # re-run the stage over hosts already past it (refresh in place)
    protocols: str = "tcp"  # PORTS stage protocol switch: "tcp" | "udp" | "both"
    sudo_password: str | None = None  # PORTS stage: fed to the shared sudo cache (never logged)
    only: list[str] | None = None  # scope the run to these hosts (per-host "run step on selected")


class AddTargetsRequest(BaseModel):
    text: str = ""        # pasted/dropped list of hosts + IPs (any common separator)


class BulkSelectRequest(BaseModel):
    """Set the operator 'selected' (picked) flag on many hosts at once — backs the row
    checkbox's shift-click range + select-all so a wide selection is one request, not N."""
    values: list[str] = []
    selected: bool = True


class EnrichScopeRequest(BaseModel):
    """Optional scope for an enrichment pass (Shodan / CVE severity / AI site-types): run on just
    these hosts. Empty/None = the action's default cohort (the current phase / all alive)."""
    only: list[str] | None = None
    # version-CVE only: which discovery providers to run. None → the full enabled registry
    # ("auto": NVD + OSV + EUVD + Shodan CVEDB + any keyed VulnCheck/GHSA, with EPSS + CVE Crowd
    # signal overlays). "nvd"/"cvedb" force a single provider (back-compat / non-commercial ToS).
    source: str | None = None


class SiteTypeRequest(BaseModel):
    site_type: str = ""   # curated label or free text; "" clears the override


class NodeFieldsRequest(BaseModel):
    """Operator inline-edits of a host's probed fields — only the keys actually sent are
    applied (a single-cell edit posts just that field)."""
    scheme: str | None = None            # http | https
    http_status: int | None = None       # null clears
    title: str | None = None
    server: str | None = None
    technologies: list[str] | None = None


def _node_dict(n) -> dict:
    d = {
        "value": n.value, "ntype": n.ntype.value, "stage": n.stage.value,
        "selected": n.selected, "alive": n.alive,
        "eliminated_stage": n.eliminated_stage.value if n.eliminated_stage else None,
        "eliminated_reason": n.eliminated_reason,
    }
    # Surface the common enrichment fields the table shows.
    for k in ("ip", "ptr", "http_status", "scheme", "port", "title", "server", "screenshot",
              "score", "score_breakdown", "technologies", "operator_type", "ai_type",
              "net_org", "net_asn", "hosting", "cdn", "cdn_name", "shodan", "cluster_size",
              "duplicate_of", "fingerprints", "os", "notes", "fuzz", "ferox", "fuzz_shots"):
        if k in n.data:
            d[k] = n.data[k]
    # Structured L4 open ports (from a live nmap scan OR a parser import) — the {port, proto,
    # service, product, version} shape. Surfaced so the frontend can show the actual port numbers
    # on funnel load / reload (previously only the transient live-scan stream carried them, so an
    # imported or reloaded host showed "port scan" with no numbers).
    open_ports = n.data.get("open_ports")
    if isinstance(open_ports, list) and open_ports:
        d["open_ports"] = open_ports
    # Responding web ports (host-node + port-children): each a light summary for a sub-row.
    ports = n.data.get("ports")
    if isinstance(ports, list) and len(ports) > 1:     # only surface when there's >1 (else it's just the primary)
        d["ports"] = [{kk: p.get(kk) for kk in ("port", "scheme", "http_status", "title",
                                                "server", "screenshot") if p.get(kk) not in (None, "")}
                      for p in ports]
    # Findings = what the loud Deep stage actually discovered (nuclei matches +
    # exposed common paths). Enrichment like screenshots/tech is NOT a finding.
    nuclei = n.data.get("nuclei") or {}
    paths = n.data.get("paths") or []
    fuzz = n.data.get("fuzz") or []               # ffuf content-discovery hits
    ferox = n.data.get("ferox") or []             # feroxbuster content-discovery hits
    nikto = n.data.get("nikto") or {}             # nikto web-server findings
    findings = (int(nuclei.get("count") or 0) + len(paths) + len(fuzz)
                + len(ferox) + int(nikto.get("count") or 0))
    if findings:
        d["findings"] = findings
        # A readable list of WHAT the findings are, so the count isn't opaque (shown on hover /
        # expand in the UI): nuclei + nikto matches (with severity), exposed paths, then content hits.
        detail: list[str] = []
        for f in (nuclei.get("findings") or [])[:25]:
            name = f.get("name") or f.get("template") or "nuclei match"
            sev = (f.get("severity") or "").strip()
            detail.append(f"[{sev}] {name}" if sev else str(name))
        for f in (nikto.get("findings") or [])[:25]:
            name = f.get("name") or "nikto finding"
            sev = (f.get("severity") or "").strip()
            detail.append(f"[{sev}] {name}" if sev else str(name))
        for p in paths[:25]:
            path = p.get("path") if isinstance(p, dict) else p
            if path:
                detail.append(f"path: {path}")
        for p in (fuzz + ferox)[:25]:
            path = p.get("path") if isinstance(p, dict) else p
            if path:
                detail.append(f"content: {path}")
        if detail:
            d["findings_list"] = detail
    ov = n.data.get("overrides")
    if ov:
        d["edited_fields"] = sorted(ov.keys())     # which fields the operator manually set
    # Which per-host Scan-panel tools have been run on this host (drives the row tags + the
    # Select box's per-tool counters). Just the names — full output is fetched on demand.
    scans = n.data.get("scans")
    if isinstance(scans, dict) and scans:
        d["scanned_tools"] = sorted(scans.keys())
    return d


def _state_dict(funnel: Funnel) -> dict:
    prof = get_profile(funnel.stealth_profile)
    return {
        "engagement_id": funnel.engagement_id,
        "stealth_profile": funnel.stealth_profile,
        "total_requests": funnel.total_requests,
        "total_blocks": funnel.total_blocks,
        "loud_stages": [s.value for s in LOUD_STAGES],
        "stages": [s.value for s in STAGE_ORDER],
        "counts": funnel.counts(),
        "eliminated_summary": funnel.eliminated_summary(),
        "nodes": [_node_dict(n) for n in funnel.nodes.values()],
        # Enough for the UI to estimate a stage's wall-time (hosts × per-host requests ÷
        # rate budget) and re-estimate live when the profile changes. Select/Seed = 0 work.
        "pacing": {
            "rpm": prof.global_rpm,
            "per_host_gap": prof.per_host_gap,
            "req_per_host": {s.value: (0 if s in (Stage.SELECT, Stage.SEED)
                                       else _REQ_PER_HOST.get(s, 1)) for s in STAGE_ORDER},
            # Visual (gowitness) is concurrency-bound, not rate-bound — the UI estimates it
            # as ceil(hosts / visual_threads) × visual_sec_per_host instead of the rate model.
            "visual_threads": visual_threads(prof),
            "visual_sec_per_host": 8,
        },
    }


def _require_engagement(conn, engagement_id: str) -> None:
    if not conn.execute("SELECT id FROM engagements WHERE id=?", (engagement_id,)).fetchone():
        raise HTTPException(status_code=404, detail="Engagement not found")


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


# Column order for the CSV export — stable and deliverable-friendly. Kept flat (one row
# per host) so it opens cleanly in Excel and Google Sheets with no post-processing.
_CSV_COLUMNS = [
    ("value", "host"), ("ntype", "type"), ("stage", "stage_reached"),
    ("alive", "alive"), ("selected", "selected"),
    ("ip", "ip"), ("hosting", "hosting"), ("net_org", "network_owner"), ("net_asn", "asn"),
    ("cdn_name", "cdn"),
    ("scheme", "scheme"), ("http_status", "http_status"), ("web_ports", "web_ports"),
    ("title", "title"), ("server", "server"), ("technologies", "technologies"),
    ("score", "score"), ("score_breakdown", "score_breakdown"), ("findings", "findings"),
    ("screenshot", "screenshot"),
    ("eliminated_stage", "eliminated_stage"), ("eliminated_reason", "eliminated_reason"),
]


def _web_ports_str(ports) -> str:
    """All responding web ports as 'scheme:port→status' text, when a host answers on more than one
    (the scheme/http_status columns carry only the primary). Empty for single-port hosts — mirrors
    the Excel/HTML exports so the CSV shows a host's other ports too (e.g. 404 on :443 but 200 on :80)."""
    if not isinstance(ports, list) or len(ports) <= 1:
        return ""
    parts = []
    for p in ports:
        if isinstance(p, dict) and p.get("port"):
            st = p.get("http_status")
            parts.append(f"{p.get('scheme') or 'https'}:{p['port']}→{st if st is not None else '—'}")
    return ", ".join(parts)


def _csv_cell(value) -> str:
    """Flatten the richer node fields (lists, dicts, bools) into spreadsheet-friendly text.
    Every cell is passed through escape_formula so a target-derived value beginning with
    `= + - @` (or a tab/CR) can't execute as a formula when the CSV is opened in Excel/Sheets."""
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "yes" if value else "no"
    elif isinstance(value, list):
        text = ", ".join(str(v) for v in value)
    elif isinstance(value, dict):
        # e.g. score_breakdown {"tls": 10, "waf": -5} -> "tls=10; waf=-5"
        text = "; ".join(f"{k}={v}" for k, v in value.items())
    else:
        text = str(value)
    return escape_formula(text)


@router.get("/{engagement_id}/export.csv")
async def export_funnel_csv(engagement_id: str, scope: str = "all"):
    """Funnel hosts in the chosen scope as a CSV the operator can open in Excel or import into
    Google Sheets. `scope` (shared with the Excel/HTML exports): selected | live | eliminated |
    all (default keeps every host, including eliminated ones with their drop stage/reason)."""
    scope = (scope or "all").lower()
    if scope not in EXPORT_SCOPES:
        raise HTTPException(status_code=400,
                            detail=f"scope must be one of: {', '.join(EXPORT_SCOPES)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([header for _, header in _CSV_COLUMNS])
    # filter_nodes already orders alive/selected first, then the rest — actionable rows lead.
    for node in filter_nodes(funnel, scope):
        d = _node_dict(node)
        d["web_ports"] = _web_ports_str(node.data.get("ports"))
        writer.writerow([_csv_cell(d.get(key)) for key, _ in _CSV_COLUMNS])

    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in engagement_id) or "engagement"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="active_hosts_{scope}_{safe}.csv"'},
    )


@router.get("/{engagement_id}/export.xlsx")
async def export_funnel_xlsx(engagement_id: str, scope: str = "all", shots_only: bool = False):
    """Funnel hosts in the chosen scope as an .xlsx with each gowitness screenshot
    embedded in its row — a self-contained, emailable deliverable (the image bytes live
    inside the file, so a recipient sees them offline). `scope` selects which hosts go in:
    selected | live | eliminated | all."""
    scope = (scope or "all").lower()
    if scope not in EXPORT_SCOPES:
        raise HTTPException(status_code=400,
                            detail=f"scope must be one of: {', '.join(EXPORT_SCOPES)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    # Building the workbook does image decode/resize + zip writes — offload off the loop.
    data = await asyncio.to_thread(build_workbook, funnel, engagement_id,
                                   scope=scope, shots_only=shots_only)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in engagement_id) or "engagement"
    return StreamingResponse(
        iter([data]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition":
                 f'attachment; filename="active_hosts_{scope}_{safe}.xlsx"'},
    )


@router.get("/{engagement_id}/export.html")
async def export_funnel_html(engagement_id: str, scope: str = "all", shots_only: bool = False,
                             accent: str | None = None):
    """Funnel hosts in the chosen scope as a single self-contained interactive HTML file:
    mirrors the live Active tab's columns/format, Hannibal-branded, with data embedded
    inline and screenshots as base64 data-URIs, so it sorts/filters/expands and shows
    screenshots offline with no dependency on a running Hannibal. `scope`:
    selected | live | eliminated | all. `accent` = the operator's theme hex (validated)."""
    scope = (scope or "all").lower()
    if scope not in EXPORT_SCOPES:
        raise HTTPException(status_code=400,
                            detail=f"scope must be one of: {', '.join(EXPORT_SCOPES)}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        row = conn.execute("SELECT name FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    title = (row["name"] if row and row["name"] else engagement_id)

    # Base64-embedding screenshots is CPU/IO — offload off the event loop.
    doc = await asyncio.to_thread(build_html, funnel, engagement_id, scope=scope,
                                  shots_only=shots_only, title=title, accent=accent)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in engagement_id) or "engagement"
    return StreamingResponse(
        iter([doc.encode("utf-8")]),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="active_hosts_{scope}_{safe}.html"'},
    )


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
                                    detail="No completed passive run found for this engagement — run a passive OSINT scan first.")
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
        raise HTTPException(status_code=500, detail=f"seed failed: {type(exc).__name__}: {str(exc)[:200]}")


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
                                detail=f"Only private / non-routable IPs found ({len(private)}) — these are excluded "
                                       "from scanning. Paste a public host or IP.")
        raise HTTPException(status_code=400,
                            detail="No valid hosts or IPs found — paste one host or IP per line.")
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


async def _advance_takeover(engagement_id: str, body: AdvanceRequest):
    """Run the dangling-CNAME subdomain-takeover sweep over the alive cohort (or a hand-picked
    `only` subset), streaming a per-node verdict then a final state event. Mirrors the quiet
    advance SSE pattern; writes node.data['takeover'] and persists on completion/halt."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    governor = StealthGovernor(get_profile(funnel.stealth_profile))
    only = [h for h in (body.only or []) if h] or None

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'takeover'})}\n\n"
        errored = False
        try:
          with audit_context(engagement_id, "active-funnel"):
            async for ev in run_takeover(funnel, governor=governor, rerun=body.rerun, only=only):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:
            errored = True
            log.warning("active-funnel takeover failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            funnel.total_requests += governor.sent
            funnel.total_blocks += governor.blocks
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
        if not errored:                                # a failed run already told the client — no 'done'
            done = {"type": "done", "stage": "takeover",
                    "sent": governor.sent, "blocks": governor.blocks, **_state_dict(funnel)}
            yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/advance")
async def advance_stage(engagement_id: str, body: AdvanceRequest):
    """Run one quiet stage over its ready nodes, streaming a per-node event as each
    resolves, then a final state event. Persists the funnel when the stage completes."""
    # The dangling-CNAME takeover sweep is a quiet post-resolve enrichment, not a pipeline
    # Stage enum member — run it through its own branch so the operator can trigger it too.
    if body.stage == "takeover":
        return await _advance_takeover(engagement_id, body)
    try:
        stage = Stage(body.stage)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"unknown stage: {body.stage}")
    # The funnel is all quiet stages now — loud scanning moved to the per-host Scan panel.
    if stage not in _QUIET:
        raise HTTPException(status_code=400, detail=f"stage '{stage.value}' can't be advanced")

    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    governor = StealthGovernor(get_profile(funnel.stealth_profile))

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': stage.value})}\n\n"
        try:
          with audit_context(engagement_id, "active-funnel"):
            rerun = body.rerun
            # A non-empty `only` scopes the stage to a hand-picked subset (the "Run step on N
            # selected" toolbar action); the runner reinstates any dropped-at-this-stage pick and
            # decides advance/eliminate per host, so a mixed selection is handled in one pass.
            only = [h for h in (body.only or []) if h] or None
            if stage == Stage.RESOLVE:
                gen = run_resolve(funnel, governor=governor, rerun=rerun, only=only)
            elif stage == Stage.LIVENESS:
                gen = run_liveness(funnel, governor=governor, rerun=rerun, only=only)
            elif stage == Stage.FINGERPRINT:
                gen = run_fingerprint(funnel, governor=governor, rerun=rerun, only=only)
            elif stage == Stage.SELECT:
                gen = run_select(funnel, rerun=rerun, only=only)
            else:
                gen = run_visual(funnel, engagement_id, rerun=rerun, only=only)
            async for ev in gen:
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            log.warning("active-funnel advance failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            # Persist progress even when the operator HALTS mid-scan (client abort → the stream
            # is cancelled and this finally still runs), so hosts already probed aren't lost.
            funnel.total_requests += governor.sent     # accumulate the footprint meter
            funnel.total_blocks += governor.blocks
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
            # A completed (or halted) stage changed node data — refresh the intel index so chat
            # memory can retrieve the new ports/tech/status. Best-effort; debounced + delta, so
            # frequent advances coalesce and only changed nodes re-embed (ADR 0007/0009).
            try:
                from src.rag.store import schedule_reindex
                schedule_reindex(engagement_id)
            except Exception:  # pragma: no cover - reindex is advisory
                log.debug("intel reindex trigger failed after funnel advance", exc_info=True)
        done = {"type": "done", "stage": stage.value,
                "sent": governor.sent, "blocks": governor.blocks, **_state_dict(funnel)}
        yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/shodan")
async def enrich_shodan(engagement_id: str, body: EnrichScopeRequest | None = None):
    """Two-tier Shodan enrichment: the free keyless InternetDB (ports / CVEs / CPEs / tags) for
    breadth, plus the keyed /shodan/host lookup (services, versions, HTTP components, TLS/JARM,
    CVSS) for depth when a key is configured. PASSIVE — queries Shodan by IP, never the target.
    Works with no API key (InternetDB only). Scope: `only` runs on just those hosts; omitted =
    the current-phase cohort. Streams a per-node event then a final state event."""
    from src.config import get_config
    from src.osint.passive import _api_key
    cfg = get_config().osint
    has_key = bool(_api_key("shodan_api_key", cfg.shodan_api_key_env))
    only = [h for h in ((body.only if body else None) or []) if h] or None
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'shodan', 'keyed': has_key})}\n\n"
        try:
          with audit_context(engagement_id, "active-funnel"):
            async for ev in run_shodan(funnel, keyed=has_key, only=only):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            log.warning("active-funnel shodan failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        with get_conn() as conn:
            save_funnel(funnel, conn=conn)
        done = {"type": "done", "stage": "shodan", **_state_dict(funnel)}
        yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/cve-db/status")
async def cve_db_status_route():
    """Is the local CVE grading mirror built, how many CVEs, and when refreshed?"""
    from src.osint import cve_db
    return cve_db.status()


@router.post("/cve-db/build")
async def cve_db_build_route(incremental: bool = False):
    """Build/refresh the local CVE grading mirror from the fkie-cad GitHub feeds (works where
    NVD's own endpoint doesn't). `incremental=true` pulls only the last-8-days delta. Streams a
    per-feed progress event then a final status event. One-time-ish; grading itself is offline."""
    from src.osint import cve_db

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'cve-db', 'incremental': incremental})}\n\n"
        try:
            async for ev in cve_db.build_or_update(incremental=incremental):
                yield f"data: {json.dumps({'type': 'progress', **ev})}\n\n"
        except Exception as exc:
            log.warning("cve-db build failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        yield f"data: {json.dumps({'type': 'done', **cve_db.status()})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/cve-severity")
async def enrich_cve_severity_route(engagement_id: str, body: EnrichScopeRequest | None = None):
    """Grade every CVE the funnel has surfaced with base score + exploit category + CISA-KEV
    (so the report can colour-code them), stored per-node under shodan['cve_meta']. OFFLINE —
    reads the local CVE mirror (build it via /cve-db/build), plus any CVSS the keyed Shodan tier
    already collected. Instant + deterministic. Scope: `only` grades just those hosts' CVEs;
    omitted = every alive host carrying CVEs. Streams a per-CVE event then a final state event."""
    only = [h for h in ((body.only if body else None) or []) if h] or None
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'cve'})}\n\n"
        errored = False
        try:
          with audit_context(engagement_id, "active-funnel"):
            # lazy=True lets misses on the local NVD mirror fall back to a per-CVE
            # GitHub fetch (fkie-cad, IPv4 via curl -4 — the box has no IPv6), so
            # the funnel grades every CVE even before the full mirror is built.
            # 404s are negatively cached; the enricher stays offline + deterministic.
            async for ev in enrich_cve_severity(funnel, lazy=True, only=only):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            errored = True
            log.warning("active-funnel cve-severity failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            # Persist partial work on ANY exit — including a client disconnect / cancellation
            # mid-pass (CancelledError bypasses the except), so folded grades aren't lost.
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
        if not errored:                                # a failed run already told the client — no 'done'
            done = {"type": "done", "stage": "cve", **_state_dict(funnel)}
            yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/version-cves")
async def enrich_version_cves_route(engagement_id: str, body: EnrichScopeRequest | None = None):
    """Correlate each host's FINGERPRINTED product versions (Server/X-Powered-By banners, nmap
    service versions, Shodan CPEs — all already gathered) to real CVEs via the CVE source
    (NVD → Shodan CVEDB → offline searchsploit) and fold them into shodan.vulns/cvss/cve_meta,
    so the row chips + the CVE-severity grader + the reports all pick them up. Unlike the Shodan
    tier this covers every fingerprinted host, not just Shodan-indexed IPs. Scope: `only` limits
    to those hosts; omitted = the whole alive cohort. Streams a per-host event then a state event.
    Audited (the tool queries land in the engagement's audit trail via audit_context)."""
    only = [h for h in ((body.only if body else None) or []) if h] or None
    # Default to the full enabled multi-source registry; an operator can pin a single provider.
    source = (body.source if body else None) or "auto"
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'version_cve'})}\n\n"
        errored = False
        try:
          with audit_context(engagement_id, "active-funnel"):
            async for ev in enrich_version_cves(funnel, only=only, source=source):
                yield f"data: {json.dumps({'type': 'node', **ev})}\n\n"
        except Exception as exc:                       # never leave the stream hanging
            errored = True
            log.warning("active-funnel version-cves failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        finally:
            # Persist partial work on ANY exit — including a client disconnect / cancellation
            # mid-pass (CancelledError bypasses the except), so folded CVEs aren't lost.
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
        if not errored:                                # a failed run already told the client — no 'done'
            done = {"type": "done", "stage": "version_cve", **_state_dict(funnel)}
            yield f"data: {json.dumps(done)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/{engagement_id}/classify-types")
async def classify_types_route(engagement_id: str, body: EnrichScopeRequest | None = None):
    """AI auto-classify site types in one LLM pass (text signals: hostname / title / server /
    tech / login hint). Confident labels auto-apply and re-score; the operator's manual type
    always wins. Scope: `only` classifies just those hosts; omitted = the whole alive cohort.
    Returns a summary + fresh state."""
    only = [h for h in ((body.only if body else None) or []) if h] or None
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    try:
        with audit_context(engagement_id, "active-funnel"):
            summary = await classify_types(funnel, only=only)
    except Exception as exc:
        log.exception("classify-types failed for engagement %s", engagement_id)
        raise HTTPException(status_code=500,
                            detail=f"classify failed: {type(exc).__name__}: {str(exc)[:200]}")
    if summary.get("error"):
        raise HTTPException(status_code=502, detail=f"AI classify failed: {summary['error']}")
    with get_conn() as conn:
        save_funnel(funnel, conn=conn)
    return {**summary, **_state_dict(funnel)}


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


@router.post("/{engagement_id}/node/{value}/site-type")
async def set_node_site_type(engagement_id: str, value: str, body: SiteTypeRequest):
    """Operator override of a host's site type (corrects a blank or mislabeled AI
    guess). Persists the label and re-scores the node so a curated type nudges
    Priority through the same explainable EASM model; free-text labels are stored
    for display but carry no score signal. Empty string clears the override."""
    label = (body.site_type or "").strip()[:60]
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        node = funnel.nodes.get(value)
        if node is None:
            raise HTTPException(status_code=404, detail="node not found")
        if label:
            node.data["operator_type"] = label
        else:
            node.data.pop("operator_type", None)
        score, breakdown = score_node(node.value, node.data)
        node.data["score"] = score
        node.data["score_breakdown"] = breakdown
        save_funnel(funnel, conn=conn)
    return _node_dict(node)


@router.post("/{engagement_id}/node/{value}/fields")
async def set_node_fields(engagement_id: str, value: str, body: NodeFieldsRequest):
    """Operator inline-edit of a host's probed fields (scheme / status / title / server /
    tech). Only the keys the client sends are applied; the node is re-scored (scheme/status/
    server feed the EASM model) and persisted. Manual truth beats a bad probe — a later
    re-run of that stage can overwrite these edits."""
    fields = body.model_dump(exclude_unset=True)
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        node = funnel.nodes.get(value)
        if node is None:
            raise HTTPException(status_code=404, detail="node not found")
        ov = node.data.setdefault("overrides", {})

        def _override(field, value):
            """Record an operator override (re-asserted after any re-probe) or, when
            blank/None, clear the override + current value (revert to the next probe)."""
            if value in (None, "", []):
                ov.pop(field, None)
                node.data.pop(field, None)
            else:
                ov[field] = value
                node.data[field] = value

        if "scheme" in fields:
            s = (fields["scheme"] or "").strip().lower()
            _override("scheme", s if s in ("http", "https") else None)
        if "http_status" in fields:
            _override("http_status", None if fields["http_status"] is None else int(fields["http_status"]))
        if "title" in fields:
            _override("title", (fields["title"] or "").strip()[:200])
        if "server" in fields:
            _override("server", (fields["server"] or "").strip()[:200])
        if "technologies" in fields:
            _override("technologies", [t.strip() for t in (fields["technologies"] or []) if t and t.strip()][:40])
        if not ov:
            node.data.pop("overrides", None)
        score, breakdown = score_node(node.value, node.data)
        node.data["score"] = score
        node.data["score_breakdown"] = breakdown
        save_funnel(funnel, conn=conn)
    return _node_dict(node)


class EnrichRequest(BaseModel):
    kind: str                      # "cve" | "note"
    cve_id: str | None = None
    cvss: float | None = None
    severity: str | None = None
    kev: bool = False
    category: str | None = None    # exploit class for a CVE (rce / sqli / …)
    text: str | None = None        # note body


_CVE_RE = __import__("re").compile(r"^CVE-\d{4}-\d{4,7}$", __import__("re").IGNORECASE)


@router.post("/{engagement_id}/node/{value}/enrich")
async def enrich_node(engagement_id: str, value: str, body: EnrichRequest):
    """Operator-authored intel on a host that the probes didn't surface: a manually-added CVE
    (folded into the same shodan.vulns / cve_meta the passive tier uses, so it shows in the row
    and becomes a promotable finding on the next Collect) or a freeform host note. Persisted."""
    from src.severity import normalize as _sev_norm
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        node = funnel.nodes.get(value)
        if node is None:
            raise HTTPException(status_code=404, detail="node not found")
        kind = (body.kind or "").lower()
        if kind == "note":
            text = (body.text or "").strip()[:4000]
            if text:
                node.data["notes"] = text
            else:
                node.data.pop("notes", None)
        elif kind == "cve":
            cid = (body.cve_id or "").strip().upper()
            if not _CVE_RE.match(cid):
                raise HTTPException(status_code=400, detail="invalid CVE id (expected CVE-YYYY-NNNN)")
            blob = node.data.setdefault("shodan", {})
            blob["vulns"] = sorted(set(blob.get("vulns") or []) | {cid})
            blob.setdefault("sources", [])
            if "operator" not in blob["sources"]:
                blob["sources"] = sorted(set(blob["sources"]) | {"operator"})
            sev = _sev_norm(body.severity, body.cvss)
            meta = blob.setdefault("cve_meta", {})
            meta[cid] = {"cvss": body.cvss, "severity": sev,
                         "category": body.category or None, "kev": bool(body.kev)}
            if body.cvss is not None:
                blob.setdefault("cvss", {})[cid] = body.cvss
        else:
            raise HTTPException(status_code=400, detail=f"unknown kind: {body.kind}")
        save_funnel(funnel, conn=conn)
    return _node_dict(node)


@router.get("/{engagement_id}/node/{value}/scan-commands")
async def node_scan_commands(engagement_id: str, value: str):
    """Deterministic per-host scan command templates (nuclei / ffuf / feroxbuster / nikto / nmap
    + one tech-based) pre-filled from the host's probed data. The Scan panel runs each through
    POST /api/commands/run, where the scope gate, sudo gate, UA injection, and streaming already
    live — so no per-host runner is needed here."""
    from src.osint.active_funnel.host_scan import build_commands
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    node = funnel.nodes.get(value)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    return {"host": node.value, "commands": build_commands(node)}


class RegenerateRequest(BaseModel):
    """Optional body for regenerate-commands. `id` scopes the pass to ONE command slot
    (the panel's per-row ✦ button) — nuclei|ffuf|feroxbuster|nikto|nmap|tech; omitted =
    regenerate the whole set. `current` is the operator's current text for that row, fed to
    the model as a seed to improve."""
    id: str | None = None
    current: str | None = None


@router.post("/{engagement_id}/node/{value}/regenerate-commands")
async def node_regenerate_commands(engagement_id: str, value: str,
                                   body: RegenerateRequest = Body(default=None)):
    """AI-tailored per-host scan commands: Hannibal's chat LLM rewrites the generic templates
    using this host's fingerprint (tech / server / ports / CVEs). Every returned command is run
    through the command linter (advisory warnings) and HARD-DROPPED if it falls out of engagement
    scope, so the panel can never surface an out-of-scope command. With `body.id` it regenerates a
    single command (fast, per-row ✦ button); otherwise the whole set. Falls back to the
    deterministic template(s) when the model returns nothing usable."""
    from src.osint.active_funnel.host_scan import build_commands, node_context
    from src.osint.active_funnel.regenerate import regenerate_commands
    only = body.id if body else None
    current = body.current if body else None
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        row = conn.execute("SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        funnel = load_funnel(engagement_id, conn=conn)
    node = funnel.nodes.get(value)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    scope_json = row["scope_json"] if row else ""
    try:
        with audit_context(engagement_id, "active-funnel"):
            result = await regenerate_commands(node_context(node), scope_json=scope_json,
                                               only=only, current=current)
    except Exception as exc:
        log.exception("regenerate-commands failed for %s/%s", engagement_id, value)
        raise HTTPException(status_code=502,
                            detail=f"AI regenerate failed: {type(exc).__name__}: {str(exc)[:160]}")
    if result.get("error"):
        raise HTTPException(status_code=502, detail=f"AI regenerate failed: {result['error']}")
    cmds = result.get("commands")
    if not cmds:                                            # empty AI result → deterministic fallback
        allc = build_commands(node)
        cmds = [c for c in allc if c["id"] == only] if only else allc
    return {"host": node.value, "commands": cmds}


# ── per-host scan results (Phase 2) ───────────────────────────────────────────
# Record a finished Scan-panel run on the host so the row can tag it, the Select box can count
# it, and its output can be reopened. Latest run per tool wins.

_TOOL_SLUG = __import__("re").compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_MAX_SCAN_OUTPUT = 200_000        # cap stored output so node.data stays reasonable


def _render_nmap(res: dict) -> str:
    """Render nmap_deep_scan's structured result as readable text for the stored scan output."""
    lines: list[str] = []
    if res.get("os"):
        lines.append(f"OS: {res['os']}")
    op = res.get("open_ports") or []
    if op:
        lines.append(f"{len(op)} open port(s):")
        for p in op:
            svc = " ".join(x for x in (p.get("service"), p.get("product"), p.get("version")) if x)
            lines.append(f"  {p.get('port')}/{p.get('proto', 'tcp')}  {svc}".rstrip())
    else:
        lines.append("no open ports found")
    for s in (res.get("host_scripts") or [])[:20]:
        lines.append(f"[{s.get('id')}] {(s.get('output') or '')[:300]}")
    return "\n".join(lines) or "(no result)"


class ScanResultRequest(BaseModel):
    tool: str                      # nuclei | ffuf | feroxbuster | nikto | nmap | wpscan | ...
    command: str = ""
    output: str = ""
    exit_code: int | None = None


@router.post("/{engagement_id}/node/{value}/scan-result")
async def record_scan_result(engagement_id: str, value: str, body: ScanResultRequest):
    """Record a finished Scan-panel run on the host (tool, command, output). Latest run per tool
    wins. Drives the row's tool tags and the Select box's per-tool counters."""
    tool = (body.tool or "").strip().lower()
    if not _TOOL_SLUG.match(tool):
        raise HTTPException(status_code=400, detail="invalid tool name")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        node = funnel.nodes.get(value)
        if node is None:
            raise HTTPException(status_code=404, detail="node not found")
        node.data.setdefault("scans", {})[tool] = {
            "tool": tool,
            "command": (body.command or "")[:2000],
            "output": (body.output or "")[:_MAX_SCAN_OUTPUT],
            "exit_code": body.exit_code,
            "ran_at": datetime.now(timezone.utc).isoformat(),
        }
        # Fold the tool's output into the row (findings / server). nmap enriches via its own
        # endpoint; everything else parses here (deterministic + AI fallback). Never fatal.
        if tool != "nmap":
            try:
                from src.osint.active_funnel.scan_enrich import enrich_from_scan
                await enrich_from_scan(node, tool, body.output or "")
            except Exception:
                log.debug("scan enrichment failed for %s / %s", value, tool, exc_info=True)
        save_funnel(funnel, conn=conn)
    return _node_dict(node)


@router.get("/{engagement_id}/node/{value}/scan-result/{tool}")
async def get_scan_result(engagement_id: str, value: str, tool: str):
    """The stored output of a tool's last run on this host (tag / Select-box drill-in)."""
    tool = (tool or "").strip().lower()
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    node = funnel.nodes.get(value)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    rec = (node.data.get("scans") or {}).get(tool)
    if not rec:
        raise HTTPException(status_code=404, detail="no result for that tool")
    return {"host": node.value, **rec}


class ScreenshotHitsRequest(BaseModel):
    tool: str                       # ffuf | feroxbuster
    statuses: list[int] = []        # response codes to capture, e.g. [200, 301, 302]


@router.post("/{engagement_id}/node/{value}/screenshot-hits")
async def node_screenshot_hits(engagement_id: str, value: str, body: ScreenshotHitsRequest):
    """Screenshot the ffuf/feroxbuster discovered pages whose status the operator selected.
    Reuses the gowitness pipeline (dedupes + caps at 30, routed through the run's egress) and
    stores the shots on the node (`data['fuzz_shots']`) so they surface in the Scan panel, the
    Screens gallery, and the report. Loud + post-Select + operator-initiated, so it's audited
    like any other active step."""
    tool = (body.tool or "").strip().lower()
    if tool not in ("ffuf", "feroxbuster"):
        raise HTTPException(status_code=400, detail="tool must be ffuf or feroxbuster")
    statuses = {int(s) for s in (body.statuses or [])}
    if not statuses:
        raise HTTPException(status_code=400, detail="select at least one status code")

    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    node = funnel.nodes.get(value)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")

    from src.osint.active_funnel.scan_enrich import fuzz_hit_urls
    urls = fuzz_hit_urls(node.value, node.data, tool, statuses)
    if not urls:
        return {"installed": True, "requested": 0, "captured": 0, **_node_dict(node),
                "message": "No discovered pages match the selected status codes."}

    # gowitness is an external subprocess — run it OUTSIDE the DB connection, then persist in a
    # fresh one (mirrors node_nmap_scan). audit_context routes the capture through the run's egress.
    from src.osint.screenshots import capture_screenshots
    with audit_context(engagement_id, "active-funnel"):
        result = await capture_screenshots(engagement_id, urls)
    shots = result.get("shots") or []

    # Map each new shot back to the status of the path it came from (best-effort, for the chip).
    key = "fuzz" if tool == "ffuf" else "ferox"
    path_status = {str(h.get("path") or ""): h.get("status")
                   for h in (node.data.get(key) or [])
                   if isinstance(h, dict) and h.get("status") in statuses}

    def _status_for(url: str) -> int | None:
        rest = url.split("://", 1)[-1]
        path = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
        return path_status.get(path)

    if shots:
        with get_conn() as conn:
            funnel = load_funnel(engagement_id, conn=conn)
            node = funnel.nodes.get(value)
            if node is not None:
                existing = node.data.get("fuzz_shots") or []
                seen = {s.get("file") for s in existing if isinstance(s, dict)}
                for s in shots:
                    f = s.get("file")
                    if f and f not in seen:
                        seen.add(f)
                        existing.append({"file": f, "url": s.get("url") or "",
                                         "tool": tool, "status": _status_for(s.get("url") or "")})
                node.data["fuzz_shots"] = existing[:80]
                save_funnel(funnel, conn=conn)

    return {"installed": result.get("installed", True), "error": result.get("error"),
            "requested": len(urls), "captured": len(shots), **_node_dict(node)}


class NmapScanRequest(BaseModel):
    protocols: str = "tcp"                 # tcp | udp | both
    sudo_password: str | None = None


@router.post("/{engagement_id}/node/{value}/nmap-scan")
async def node_nmap_scan(engagement_id: str, value: str, body: NmapScanRequest):
    """The per-host nmap: the SAME two-phase privileged scan the retired Ports stage used
    (nmap_deep_scan — fast SYN/UDP discovery, then -sV -O + NSE on only the open ports).
    Privileged: streams a sudo_required event when no credential is held, then the operator
    re-runs. Persists structured results (open_ports / os / host_scripts) onto the row AND records
    it under scans['nmap'] so it tags + counts like the other tools."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
    node = funnel.nodes.get(value)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    if body.sudo_password:
        from src.safeguards import sudo_session
        sudo_session.set_password(body.sudo_password)
    tcp = body.protocols in ("tcp", "both")
    udp = body.protocols in ("udp", "both")
    profile = get_profile(funnel.stealth_profile)

    async def event_stream():
        yield f"data: {json.dumps({'type': 'start', 'stage': 'nmap', 'host': node.value})}\n\n"
        from src.safeguards import sudo_session
        if sudo_session.get_password() is None:
            yield f"data: {json.dumps({'type': 'sudo_required', 'stage': 'nmap', 'message': 'The nmap scan runs privileged (SYN / UDP / OS detection) — enter your sudo password to continue.'})}\n\n"
            return
        try:
          with audit_context(engagement_id, "active-funnel"):
            from src.osint.active_probe import nmap_deep_scan
            from src.osint import http_client
            res = await nmap_deep_scan(node.value, profile=profile, tcp=tcp, udp=udp,
                                       sudo_password=sudo_session.get_password(),
                                       ua=http_client.random_user_agent())
            if res.get("method") == "sudo_failed":
                sudo_session.clear()
                yield f"data: {json.dumps({'type': 'sudo_required', 'stage': 'nmap', 'message': 'sudo password rejected — re-enter to continue.'})}\n\n"
                return
            node.data["open_ports"] = res.get("open_ports", [])
            if res.get("os"):
                node.data["os"] = res["os"]
            if res.get("host_scripts"):
                node.data["host_scripts"] = res["host_scripts"]
            output = _render_nmap(res)
            node.data.setdefault("scans", {})["nmap"] = {
                "tool": "nmap",
                "command": f"nmap two-phase ({body.protocols}): SYN/UDP discovery → -sV -O + NSE on open ports",
                "output": output,
                "exit_code": 0 if res.get("method") == "nmap" else None,
                "ran_at": datetime.now(timezone.utc).isoformat(),
            }
            with get_conn() as conn:
                save_funnel(funnel, conn=conn)
            yield f"data: {json.dumps({'type': 'output', 'text': output})}\n\n"
        except Exception as exc:                           # never leave the stream hanging
            log.warning("node nmap-scan failed", exc_info=True)
            yield f"data: {json.dumps({'type': 'error', 'error': str(exc)[:200]})}\n\n"
        yield f"data: {json.dumps({'type': 'done', 'stage': 'nmap', **_node_dict(node)})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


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


@router.post("/{engagement_id}/node/{value}/{action}")
async def node_action(engagement_id: str, value: str, action: str):
    """Operator overrides on a single node: eliminate | reinstate | select | deselect."""
    if action not in ("eliminate", "reinstate", "select", "deselect"):
        raise HTTPException(status_code=400, detail=f"unknown action: {action}")
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        funnel = load_funnel(engagement_id, conn=conn)
        node = funnel.nodes.get(value)
        if node is None:
            raise HTTPException(status_code=404, detail="node not found")
        if action == "eliminate":
            node.eliminate(node.stage, "manually excluded")
        elif action == "reinstate":
            node.reinstate()
        elif action == "select":
            node.selected = True
        else:
            node.selected = False
        save_funnel(funnel, conn=conn)
    return _node_dict(node)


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


# ── ASN scope expansion (operator-gated) ──────────────────────────────────────
# Turn the engagement's already-known public IPs into candidate scope CIDRs via the ASes
# routing them (src/osint/asn_expand.py — passive, talks to Team Cymru / RIPEstat, never the
# target). Expansion is READ-ONLY review; scope changes only when the operator clicks Add/Deny.

class AsnExpandRequest(BaseModel):
    keywords: list[str] | None = None   # org keywords; None → derive from name + scope domains
    only_ips: list[str] | None = None   # override the auto-gathered known-IP seed set


class ScopeCandidatesRequest(BaseModel):
    add: list[str] = []                 # CIDRs the operator chose to ADD to in-scope
    deny: list[str] = []                # CIDRs the operator chose to DENY (out_of_scope)


def _known_ips(funnel: Funnel, scope: Scope) -> list[str]:
    """Every public, routable IP already known for this engagement — the seed set an ASN
    expansion grows from. Node IPs (an IP node's own value + a resolved host node's A-record in
    data['ip']) UNION the engagement's individually-scoped IPs (scope.extra_ips), filtered through
    the canonical public-routable gate so RFC1918 / CGNAT / loopback / link-local are NEVER sent
    for expansion. Deduped, first-seen order."""
    raw: list[str] = []
    for n in funnel.nodes.values():
        if n.ntype == NodeType.IP:
            raw.append(n.value)
        ip = n.data.get("ip")
        if ip:
            raw.append(str(ip))
    raw.extend(scope.extra_ips)
    seen: set[str] = set()
    out: list[str] = []
    for ip in raw:
        ip = (ip or "").strip()
        if ip and ip not in seen and _ip_is_public_routable(ip):
            seen.add(ip)
            out.append(ip)
    return out


def _derive_keywords(name: str, domains: list[str]) -> list[str]:
    """Fallback org keywords when the operator provides none: alphanumeric tokens of the
    engagement name (len>=3, lowercased) plus each scope domain's registrable label
    (www.example.com -> 'example'). Deduped, first-seen order. Empty when nothing is derivable —
    the caller then REFUSES to expand, since an empty keyword filter means expand-everything."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(tok: str) -> None:
        tok = (tok or "").strip().lower()
        if len(tok) >= 3 and tok not in seen:
            seen.add(tok)
            out.append(tok)

    for tok in re.split(r"[^a-zA-Z0-9]+", name or ""):
        _add(tok)
    for d in domains or []:
        d = (d or "").strip().lower().lstrip("*.")
        if not d:
            continue
        parts = d.rsplit(".", 2)
        _add(parts[-2] if len(parts) >= 2 else parts[0])
    return out


@router.post("/{engagement_id}/asn-expand")
async def asn_expand(engagement_id: str, body: AsnExpandRequest | None = None) -> dict:
    """Grow candidate scope CIDRs from the engagement's already-known public IPs. Gathers the
    known IPs (funnel nodes + scope IPs, public-routable only) and org keywords (operator-supplied
    or derived from the engagement name + scope domains), resolves each IP to its AS, keeps the
    keyword-matching non-CDN ASes, and expands them to their announced prefixes. READ-ONLY: returns
    review candidates plus which are already in-scope / already-denied — nothing is scoped here."""
    with get_conn() as conn:
        _require_engagement(conn, engagement_id)
        row = conn.execute("SELECT scope_json, name FROM engagements WHERE id=?",
                           (engagement_id,)).fetchone()
        funnel = load_funnel(engagement_id, conn=conn)
    scope = parse_scope(row["scope_json"] if row else "")
    name = (row["name"] if row and row["name"] else "")

    only = [i.strip() for i in ((body.only_ips if body else None) or []) if i and i.strip()]
    if only:
        # An explicit seed set still passes the public-routable filter — never expand private space.
        known = list(dict.fromkeys(i for i in only if _ip_is_public_routable(i)))
    else:
        known = _known_ips(funnel, scope)
    if not known:
        raise HTTPException(status_code=400,
                            detail="No known public IPs yet — run Resolve on the funnel or add IPs to scope first")

    kw = [k.strip() for k in ((body.keywords if body else None) or []) if k and k.strip()]
    if not kw:
        kw = _derive_keywords(name, scope.domains)
    if not kw:
        # Empty keywords = NO filter in expand_scope_from_ips (expands every non-CDN ASN) — the
        # dangerous case. Refuse rather than pass an empty tuple.
        raise HTTPException(status_code=400,
                            detail="Provide at least one org keyword — expanding with no filter would pull in every non-CDN ASN")

    # Passive (Cymru + RIPEstat), non-target, but auditable — record the queries in the trail.
    with audit_context(engagement_id, "asn-expand"):
        result = await expand_scope_from_ips(known, tuple(kw))
    return {**result, "known_ips": known,
            "existing_cidrs": [str(c) for c in scope.cidrs],
            "existing_deny": [str(c) for c in scope.deny_cidrs]}


@router.post("/{engagement_id}/scope-candidates")
async def apply_scope_candidates(engagement_id: str, body: ScopeCandidatesRequest) -> dict:
    """Apply the operator's per-CIDR review into engagement scope: `add` → in-scope "cidrs",
    `deny` → "out_of_scope" (the canonical deny key the funnel gate AND the command gate both
    honor). The ONLY scope-mutation path here; runs only on an explicit operator click. Every
    CIDR is validated + canonicalized first; the read-modify-write is one transaction so a
    concurrent scope edit can't clobber it, and entries are deduped so scope_json stays clean."""
    def _norm(items: list[str]) -> tuple[list[str], list[str]]:
        good: list[str] = []
        bad: list[str] = []
        for x in items or []:
            try:
                good.append(str(ipaddress.ip_network(str(x).strip(), strict=False)))
            except ValueError:
                bad.append(str(x))
        return good, bad

    add_ok, add_bad = _norm(body.add)
    deny_ok, deny_bad = _norm(body.deny)
    invalid = add_bad + deny_bad
    if invalid:
        raise HTTPException(status_code=400, detail=f"invalid CIDR(s): {', '.join(invalid)}")

    with get_conn() as conn:
        # BEGIN IMMEDIATE so the read-modify-write of scope_json is ONE atomic transaction: a
        # concurrent scope writer waits on the RESERVED lock (busy_timeout) instead of racing on
        # a stale read and silently clobbering a just-added/denied CIDR. get_conn commits on exit.
        conn.execute("BEGIN IMMEDIATE")
        _require_engagement(conn, engagement_id)
        row = conn.execute("SELECT scope_json FROM engagements WHERE id=?",
                           (engagement_id,)).fetchone()
        try:
            scope_data = json.loads(row["scope_json"]) if row and row["scope_json"] else {}
        except (ValueError, TypeError):
            scope_data = {}
        if not isinstance(scope_data, dict):
            scope_data = {}

        def _merge(key: str, additions: list[str]) -> None:
            cur = scope_data.get(key)
            base = [str(x) for x in cur] if isinstance(cur, list) else ([str(cur)] if cur else [])
            scope_data[key] = list(dict.fromkeys(base + additions))   # dedup, first-seen order

        _merge("cidrs", add_ok)
        _merge("out_of_scope", deny_ok)
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute("UPDATE engagements SET scope_json=?, updated_at=? WHERE id=?",
                     (json.dumps(scope_data), ts, engagement_id))

    scope = parse_scope(scope_data)
    return {
        "cidrs": [str(c) for c in scope.cidrs],
        "ips": list(scope.extra_ips),
        "domains": list(scope.domains),
        "out_of_scope": [str(c) for c in scope.deny_cidrs] + list(scope.deny_domains),
    }
