"""OSINT API — SSE streaming run and result storage."""
from __future__ import annotations

import asyncio
import html
import json
import logging
import re
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import StreamingResponse, FileResponse
from pydantic import BaseModel

from src.database import get_conn
from src.osint.runner import run_osint
from src.osint.dorks import (generate_dorks, DORK_CATEGORY_LABELS,
                             normalize_category, normalize_severity)
from src.osint.breach import search_dehashed, search_hibp, MANUAL_LINKS
from src.osint import screenshots as screenshot_svc
from src.osint.audit_exec import audit_context
from src.osint.report_overrides import (load_overrides, load_history, save_overrides,
                                        reset_overrides, clean_overrides)
from src.api.routes.report_common import (_now, _norm_url)
from src.api.routes.report_common import _esc  # noqa: F401  re-exported for posture_report + tests

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/osint", tags=["osint"])

# Report builders live in their own modules (osint.py keeps the routes + Scribe-editor
# logic). exec_report lazily imports a few report-wide helpers from report_full.
from src.api.routes.exec_report import (_build_exec_report_html, _collect_dork_items,
                                        exec_pdf_templates, exec_report_section_catalogue)
from src.api.routes.exec_report import _apply_table_edits  # noqa: F401  re-exported for tests
from src.api.routes.report_full import (_build_report_html, _aggregate_findings, build_report_bundle,
                                        report_section_catalogue)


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


class FindingRequest(BaseModel):
    source: str
    finding_type: str
    title: str
    data: dict


class DorkRunRequest(BaseModel):
    target: str
    categories: list[str] = []   # category keys to generate from (empty = all)
    queries: list[str] = []      # specific dork query strings to run (empty = all generated)
    max_per_dork: int = 25       # SERP results fetched per dork before filtering
    engine: str = "serpapi"      # "serpapi" (SerpAPI+AI judge) | "claude_code" (AI-only)


class DorkVerifyRequest(BaseModel):
    target: str
    runs: list[dict] = []        # the dork-run payload (per-dork results) to verify
    active: bool = False         # True = also fetch the target's OWN domain (active OPSEC)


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
            if event.get("type") == "done":
                event = {**event, "run_id": run_id}   # client needs it for the breach-check step
            yield f"data: {json.dumps(event)}\n\n"

            if event["type"] == "finding":
                all_findings.append(event)
            elif event["type"] == "next_steps":
                next_steps = event.get("steps", [])
            elif event["type"] == "done":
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
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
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
            row = conn.execute("SELECT findings_json FROM osint_runs WHERE id=?", (body.run_id,)).fetchone()
            if row:
                try:
                    fs = json.loads(row["findings_json"] or "[]")
                except (ValueError, TypeError):
                    fs = []
                fs = [f for f in fs if not (isinstance(f, dict) and f.get("check") == "breach_creds")]
                fs.append({"type": "finding", "source": "passive", "check": "breach_creds",
                           "status": "ok", "data": data})
                conn.execute("UPDATE osint_runs SET findings_json=? WHERE id=?",
                             (json.dumps(fs), body.run_id))
    return data


@router.get("/history/{engagement_id}")
async def osint_history(engagement_id: str):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? ORDER BY started_at DESC LIMIT 20",
            (engagement_id,),
        ).fetchall()
    return [dict(r) for r in rows]


class ScreenshotRequest(BaseModel):
    engagement_id: str
    target: str


@router.post("/screenshot")
async def osint_screenshot(body: ScreenshotRequest):
    """Capture screenshots of the target's web endpoints (+ discovered subdomains
    from the latest scan) with gowitness."""
    host = body.target.split("//")[-1].split("/")[0].split(":")[0].strip().lower()
    if not host:
        raise HTTPException(status_code=400, detail="invalid target")
    urls = [f"https://{host}", f"http://{host}"]
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? AND target=? AND status='complete' "
            "ORDER BY started_at DESC LIMIT 1",
            (body.engagement_id, body.target),
        ).fetchall()
    if rows:
        agg = _aggregate_findings([dict(rows[0])])
        for w in agg["web"]:
            if w.get("url"):
                urls.append(w["url"])
        for sub in sorted(agg["subs"])[:20]:
            urls.append(f"https://{sub}")
    with audit_context(body.engagement_id, "osint-screenshot"):
        return await screenshot_svc.capture_screenshots(body.engagement_id, urls)


@router.get("/screenshots/{engagement_id}")
async def osint_screenshots_list(engagement_id: str):
    shots = screenshot_svc.list_screenshots(engagement_id)
    # Tag each screenshot with the site-type CATEGORY of the funnel host it belongs to (operator
    # pick, else the AI classification), so the gallery can be filtered by category. The reliable
    # link is the node's stored screenshot filename (formats vary), not a filename→host guess.
    try:
        from src.osint.active_funnel.store import load_funnel
        funnel = load_funnel(engagement_id)
        by_file: dict[str, str] = {}
        for n in funnel.nodes.values():
            cat = (n.data.get("operator_type")
                   or (n.data.get("ai_type") or {}).get("type") or "").strip()
            if not cat:
                continue
            for fn in [n.data.get("screenshot"),
                       *[(p or {}).get("screenshot") for p in (n.data.get("ports") or [])]]:
                if fn:
                    by_file.setdefault(fn, cat)
        for s in shots:
            c = by_file.get(s.get("file"))
            if c:
                s["category"] = c
    except Exception:
        log.warning("could not tag screenshots with categories", exc_info=True)
    return {"shots": shots}


@router.get("/screenshot/{engagement_id}/{filename}")
async def osint_screenshot_file(engagement_id: str, filename: str):
    p = screenshot_svc.screenshot_path(engagement_id, filename)
    if not p:
        raise HTTPException(status_code=404, detail="screenshot not found")
    mime = "image/jpeg" if p.suffix.lower() in (".jpg", ".jpeg") else "image/png"
    # Screenshots may be encrypted at rest — decrypt into memory and serve the plaintext bytes.
    # A plaintext (legacy) file passes through unchanged; when the file is encrypted but the vault
    # is locked, decryption fails closed and we 503 (never serve ciphertext).
    from fastapi import Response
    from src.safeguards import artifact_store, secrets
    try:
        data = artifact_store.read_bytes(p)
    except secrets.SecretsError:
        raise HTTPException(status_code=503, detail="vault locked")
    if data is None:
        raise HTTPException(status_code=404, detail="screenshot not found")
    return Response(content=data, media_type=mime)


class InitialAccessRequest(BaseModel):
    engagement_id: str


_SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")   # keep raw IPs out of the subdomain list


def _sse(d: dict) -> str:
    return f"data: {json.dumps(d)}\n\n"


async def _ia_rank_stream(engagement_id: str, agg: dict, intel: dict, apex: str):
    """Shared SSE tail for both initial-access entry points (live capture + zip import):
    analyzing phase → per-target progress → done/error, persisting the ranking."""
    yield _sse({"type": "phase", "phase": "analyzing", "captured": intel.get("count", 0)})
    from src.scoring.initial_access import rank_targets
    from src.scoring.persist import store_ranking
    q: asyncio.Queue = asyncio.Queue()
    sdir = screenshot_svc.SHOT_ROOT / engagement_id
    task = asyncio.create_task(rank_targets(
        agg, intel, apex, screenshot_dir=sdir,
        on_progress=lambda d, t, e: q.put_nowait({"type": "progress", "done": d, "total": t, "entry": e})))
    while not (task.done() and q.empty()):
        try:
            ev = await asyncio.wait_for(q.get(), timeout=0.3)
            yield _sse(ev)
        except asyncio.TimeoutError:
            continue
    try:
        result = task.result()
    except Exception as exc:
        log.warning("initial-access ranking failed for %s", engagement_id, exc_info=True)
        yield _sse({"type": "error", "error": str(exc)[:200]})
        return
    store_ranking(engagement_id, result)
    yield _sse({"type": "done", "result": result})


@router.post("/initial-access")
async def osint_initial_access(body: InitialAccessRequest):
    """Capture every resolving subdomain with gowitness, then have the LLM rank all
    resolving hosts by initial-access priority for a red-team operator. Streams
    progress as Server-Sent Events (capture phase → per-target analysis → done),
    and persists the ranking so it survives reload and renders in the report."""
    with get_conn() as conn:
        if not conn.execute("SELECT id FROM engagements WHERE id=?", (body.engagement_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = [dict(r) for r in conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? AND status='complete'",
            (body.engagement_id,)).fetchall()]
    if not runs:
        raise HTTPException(status_code=400, detail="Run a recon scan first")

    agg = _aggregate_findings(runs)
    apex = str(runs[-1].get("target") or "").split("//")[-1].split("/")[0].split(":")[0].strip().lower()
    resolving = sorted(h for h, e in (agg.get("subs") or {}).items() if e.get("ips"))
    urls: list[str] = []
    for h in resolving:
        urls += [f"https://{h}", f"http://{h}"]

    async def event_stream():
        yield _sse({"type": "phase", "phase": "capturing", "hosts": len(resolving)})
        intel = await screenshot_svc.capture_web_intel(body.engagement_id, urls)
        async for ev in _ia_rank_stream(body.engagement_id, agg, intel, apex):
            yield ev

    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS)


@router.post("/initial-access/import")
async def osint_initial_access_import(file: UploadFile = File(...), engagement_id: str = Form(...)):
    """Ingest an uploaded gowitness capture .zip (auto-detects SQLite/JSONL/CSV + PNGs)
    and rank its hosts exactly like the live button — merging with the engagement's recon
    if present — then persist. Streams SSE (extracting → per-target analysis → done)."""
    with get_conn() as conn:
        eng = conn.execute("SELECT scope_json FROM engagements WHERE id=?",
                           (engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        scope_json = eng["scope_json"]
        runs = [dict(r) for r in conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? AND status='complete'",
            (engagement_id,)).fetchall()]
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="empty file")
    if len(data) > 512 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="file too large (max 512 MB)")

    agg = _aggregate_findings(runs) if runs else {}
    apex = (str(runs[-1].get("target") or "").split("//")[-1].split("/")[0].split(":")[0].strip().lower()
            if runs else "")

    async def event_stream():
        yield _sse({"type": "phase", "phase": "extracting"})
        intel = await asyncio.get_event_loop().run_in_executor(
            None, screenshot_svc.ingest_gowitness_zip, engagement_id, data)
        # Fold any in-scope host the capture looked at (url + redirect final_url) into the
        # engagement's subdomain list if it isn't already known.
        added = _persist_gowitness_subs(engagement_id, intel, scope_json, apex,
                                        set((agg.get("subs") or {}).keys()))
        if added:
            yield _sse({"type": "phase", "phase": "subdomains_added",
                        "count": len(added), "hosts": added[:50]})
        async for ev in _ia_rank_stream(engagement_id, agg, intel, apex):
            yield ev

    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS)


def _persist_gowitness_subs(engagement_id: str, intel: dict, scope_json, apex: str,
                            existing: set[str]) -> list[str]:
    """Add in-scope hosts an uploaded gowitness capture looked at to the subdomain list.
    Returns the newly-added hosts. IPs and out-of-scope / already-known hosts are skipped;
    persisted as a `gowitness_subs` osint_run the aggregator treats as passive subdomains."""
    from src.osint.active_funnel.scope import ScopeGate

    gate = ScopeGate.from_engagement(scope_json, apex)
    new: list[str] = []
    seen = set(existing)
    for h in screenshot_svc.hosts_from_web_intel(intel):
        if h in seen or _IPV4_RE.match(h) or not gate.allows(h):
            continue          # skip dupes, bare IPs, and anything outside authorized scope
        seen.add(h)
        new.append(h)
    if not new:
        return []
    findings = json.dumps([{"check": "gowitness_subs", "data": {"subdomains": new}}])
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, started_at) "
            "VALUES (?, ?, 'passive', 'complete', ?, ?)",
            (engagement_id, apex or "gowitness-import", findings, _now()))
    return new


@router.get("/initial-access/{engagement_id}")
async def osint_initial_access_load(engagement_id: str):
    """The persisted initial-access ranking for an engagement (or an empty shell)."""
    from src.scoring.persist import load_ranking
    return load_ranking(engagement_id)


@router.get("/diff/{engagement_id}")
async def osint_diff(engagement_id: str, target: str):
    """Compare the two most recent completed scans of `target` and report what
    changed — new/removed subdomains, open ports, web services, lookalikes, emails.
    Turns repeat scans into attack-surface monitoring."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? AND target=? AND status='complete' "
            "ORDER BY started_at DESC LIMIT 2",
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


@router.get("/api-status")
async def osint_api_status():
    """Return {service_id: configured?} for every registered API service."""
    from src.osint.breach import _load_creds
    from src.osint.api_services import status_map
    return status_map(_load_creds())


@router.get("/api-services")
async def osint_api_services():
    """Registry for the credentials UI: services grouped by category, with their
    input fields and current configured state (no secret values are returned)."""
    from src.osint.breach import _load_creds
    from src.osint.api_services import services_payload, CATEGORY_ORDER
    return {"services": services_payload(_load_creds()), "categories": CATEGORY_ORDER}


@router.get("/theharvester-sources")
async def osint_theharvester_sources():
    """Per-scan source picker: every theHarvester `-b` source, whether it needs a
    key, and whether that key is configured. Includes the default selection."""
    from src.osint.breach import _load_creds
    from src.osint.api_services import (
        theharvester_picker, default_selected_sources, CATEGORY_ORDER,
    )
    creds = _load_creds()
    return {
        "sources": theharvester_picker(creds),
        "default_selected": default_selected_sources(creds),
        "categories": CATEGORY_ORDER,
    }


class CredentialsRequest(BaseModel):
    # Free-form {field_name: value}; only fields known to the registry are saved.
    fields: dict[str, str] = {}


@router.post("/credentials")
async def save_credentials(body: CredentialsRequest):
    """Store API credentials encrypted at rest. Only non-empty, registry-known
    fields are saved/updated, so blank inputs never wipe an already-saved key.

    Requires HANNIBAL_SECRET; without it we refuse rather than write plaintext."""
    import stat
    from pathlib import Path
    from src.osint.api_services import all_field_keys
    from src.osint.breach import _load_creds
    from src.safeguards import secrets

    if not secrets.secret_available():
        raise HTTPException(
            status_code=400,
            detail="Vault is locked — unlock with your operator passphrase to store credentials.",
        )

    known = all_field_keys()
    enc_path = Path("./data/credentials.json.enc")
    legacy_path = Path("./data/credentials.json")
    enc_path.parent.mkdir(parents=True, exist_ok=True)

    # Load current creds. If an encrypted store exists but can't be decrypted with the
    # passphrase in effect, ABORT — otherwise we'd rebuild from {} and overwrite it with
    # only the new field, silently destroying every previously-saved key.
    existing: dict
    if enc_path.exists():
        try:
            existing = secrets.decrypt(enc_path.read_bytes())
        except secrets.SecretsError:
            raise HTTPException(
                status_code=409,
                detail="Existing credentials can't be decrypted with the current passphrase — "
                       "unlock with the correct one before saving (saving now would erase them).",
            )
    else:
        # No encrypted store yet: _load_creds() migrates any legacy plaintext.
        existing = _load_creds()

    saved = 0
    for field, raw in (body.fields or {}).items():
        if field not in known:
            continue
        val = (raw or "").strip()
        if val:
            existing[field] = val
            saved += 1

    try:
        enc_path.write_bytes(secrets.encrypt(existing))
        enc_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except secrets.SecretsError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Belt-and-suspenders: never leave a plaintext copy behind.
    if legacy_path.exists():
        try:
            legacy_path.unlink()
        except Exception:
            log.warning("Could not remove legacy plaintext credentials.json")

    return {"saved": True, "count": saved}


@router.get("/dorks")
async def get_dorks(
    target: str = Query(..., description="Target domain"),
    categories: str = Query("", description="Comma-separated category keys (default all)"),
):
    """Generate Google dork queries for a target."""
    cats = [c.strip() for c in categories.split(",") if c.strip()]
    dorks = generate_dorks(target, cats)
    return {"dorks": dorks, "categories": DORK_CATEGORY_LABELS}


@router.post("/dorks/run")
async def run_dorks_endpoint(body: DorkRunRequest):
    """Execute selected Google dorks via the chosen engine + relevance filter (opt-in).

    engine="serpapi" → SerpAPI SERPs + LLM judge (paid per query, faithful operators).
    engine="claude_code" → Claude Code's WebSearch runs the dorks (no API, subscription).
    """
    if not body.target.strip():
        raise HTTPException(status_code=400, detail="target is required")

    only = set(body.queries) or None

    if body.engine == "claude_code":
        import asyncio
        from src.osint.dork_ai_runner import run_dorks_ai, DorkAIError
        try:
            return await asyncio.get_event_loop().run_in_executor(
                None, lambda: run_dorks_ai(body.target.strip(), body.categories, only))
        except DorkAIError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    from src.osint.breach import _load_creds
    from src.osint.dork_runner import run_dorks
    try:
        return await run_dorks(body.target.strip(), body.categories,
                               _load_creds(), body.max_per_dork, only)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/dorks/verify")
async def verify_dorks_endpoint(body: DorkVerifyRequest):
    """Agentically verify confident dork hits via Claude Code (WebFetch). Opt-in.

    Hybrid OPSEC: off-site URLs are fetched; the target's own domain is judged
    snippet-only unless `active=True`. Returns a curated high-value shortlist.
    """
    import asyncio
    from src.osint.dork_verifier import verify_dorks, DorkVerifyError

    if not body.target.strip():
        raise HTTPException(status_code=400, detail="target is required")
    try:
        return await asyncio.get_event_loop().run_in_executor(
            None, lambda: verify_dorks(body.target.strip(), body.runs, body.active))
    except DorkVerifyError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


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


@router.get("/report/sections")
def osint_report_sections():
    """Section catalogues for the report pickers. `findings` = the Findings-Report (client)
    section list; `groups` = the grouped Technical-report catalogue. Both static (data-
    independent) — the UI shows all sections; ones with no data simply don't render.
    Declared before /report/{engagement_id} so the literal path wins over the path param."""
    return {"findings": exec_report_section_catalogue(), "groups": report_section_catalogue()}


@router.get("/report/{engagement_id}")
async def osint_report(engagement_id: str, request: Request):
    """Build and render a styled HTML OSINT report for the engagement.

    Query params carry the live UI theme colors (bg, panel, purple, ...) so the
    report matches the system color at generation time. `print=1` auto-opens the
    browser print dialog for Save-as-PDF.
    """
    params = dict(request.query_params)
    want_print = params.pop("print", "") in ("1", "true", "yes")
    fmt = params.pop("format", "")  # "pdf" → server-side Chromium render (exec only)
    style = params.pop("style", "")  # "exec"/"executive" → leadership deliverable
    classification = params.pop("classification", "Confidential")
    prepared_for = params.pop("prepared_for", "")
    report_title = params.pop("title", "")
    tz = params.pop("tz", "UTC")       # operator's timezone (IANA name or UTC) for timestamps
    hour = params.pop("hour", "24")    # "12" | "24" — hour format for timestamps
    # Technical-report section picker: csv of _sec_id ids. Empty/absent = all sections.
    sections_param = params.pop("sections", "")
    include = {s for s in (x.strip() for x in sections_param.split(",")) if s} if sections_param else None
    # Redact secrets before export (default ON). Popped BEFORE `theme = params` so it is
    # never mistaken for a theme color key. Only "0"/"false"/"no" opts out to raw values.
    redact = params.pop("redact", "1") not in ("0", "false", "no")
    params.pop("_bust", None)  # iframe cache-buster (AI report editor live preview); ignore
    theme = params  # remaining keys are theme color overrides
    with get_conn() as conn:
        eng = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? ORDER BY started_at DESC",
            (engagement_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE engagement_id=? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
        # Commands actually executed for this engagement (Recon-tab inline runs and
        # any other operator-run commands land here via the audit trail).
        commands = conn.execute(
            """SELECT command, output, exit_code, timestamp FROM audit_log
               WHERE engagement_id=? AND event_type='executed'
               ORDER BY timestamp ASC""",
            (engagement_id,),
        ).fetchall()

    if style in ("exec", "executive"):
        if fmt == "pdf":
            # Server-side render: edge-anchored running header/footer + page numbers that
            # a browser print dialog can't deliver. Build the HTML in pdf_mode (drops the
            # on-screen chrome + in-HTML header/footer) and let Chromium paint the rest.
            from src.osint.pdf_export import html_to_pdf, PdfRenderError
            from starlette.concurrency import run_in_threadpool
            eng_d = dict(eng)
            ov = load_overrides(engagement_id)
            page = _build_exec_report_html(
                eng_d, [dict(r) for r in runs], [dict(f) for f in findings],
                theme=theme, want_print=False, classification=classification,
                prepared_for=prepared_for, report_title=report_title,
                overrides=ov, pdf_mode=True, include=include, redact=redact,
            )
            header_html, footer_html = exec_pdf_templates(
                eng_d.get("name", "Engagement"), classification, ov)
            try:
                pdf_bytes = await run_in_threadpool(
                    html_to_pdf, page, header_html=header_html, footer_html=footer_html)
            except PdfRenderError as exc:
                raise HTTPException(status_code=503, detail=str(exc))
            return Response(
                content=pdf_bytes, media_type="application/pdf",
                headers={"Content-Disposition":
                         f'attachment; filename="osint_exec_report_{engagement_id[:8]}.pdf"'},
            )
        page = _build_exec_report_html(
            dict(eng), [dict(r) for r in runs], [dict(f) for f in findings],
            theme=theme, want_print=want_print, classification=classification,
            prepared_for=prepared_for, report_title=report_title,
            overrides=load_overrides(engagement_id), include=include, redact=redact,
        )
        filename = f"osint_exec_report_{engagement_id[:8]}.html"
    else:
        page = _build_report_html(
            dict(eng), [dict(r) for r in runs], [dict(f) for f in findings],
            commands=[dict(c) for c in commands], theme=theme, want_print=want_print,
            tz=tz, hour=hour, include=include, redact=redact,
        )
        filename = f"osint_report_{engagement_id[:8]}.html"

    def _stream():
        yield page

    return StreamingResponse(
        _stream(),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="{filename}"'},
    )


@router.get("/report/bundle/{engagement_id}")
async def osint_report_bundle(engagement_id: str, request: Request):
    """Download a self-contained .zip of the full OSINT report (HTML + screenshots).

    Unzip and open index.html — the full, interactive report renders offline with no
    server, so it can be handed to anyone. Theme colors are carried via query params to
    match the live system color at download time.
    """
    params = dict(request.query_params)
    # Redact secrets before export (default ON) — popped before `theme = params` so it is
    # never mistaken for a theme color key. This zip is explicitly built to be handed off-box.
    redact = params.pop("redact", "1") not in ("0", "false", "no")
    params.pop("_bust", None)
    theme = params  # remaining keys are theme color overrides
    with get_conn() as conn:
        eng = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? ORDER BY started_at DESC",
            (engagement_id,),
        ).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE engagement_id=? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
        commands = conn.execute(
            """SELECT command, output, exit_code, timestamp FROM audit_log
               WHERE engagement_id=? AND event_type='executed' ORDER BY timestamp ASC""",
            (engagement_id,),
        ).fetchall()

    eng_d = dict(eng)
    data = build_report_bundle(
        eng_d, [dict(r) for r in runs], [dict(f) for f in findings],
        commands=[dict(c) for c in commands], theme=theme, redact=redact,
    )
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", (eng_d.get("name") or engagement_id))[:40] or "report"
    return Response(
        content=data, media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="hannibal_report_{safe}.zip"'},
    )


# ── AI report editor (OSINT Executive report) ────────────────────────────────────
# Chat-driven, non-destructive editing of the executive deliverable. The LLM returns a
# complete overrides object each turn; we validate it against the report's real section
# list and persist it. Edits never touch osint_findings — see report_overrides.py.

_EXEC_INSTRUCTIONS_PATH = Path(__file__).resolve().parents[3] / "config" / "exec_report_instructions.md"
_EXEC_INSTRUCTIONS_DEFAULT = (
    "You are an editing assistant for the OSINT Executive report. Make changes only by "
    "returning non-destructive overrides; never invent data. Respond with ONLY a JSON "
    'object: {"overrides": {...}, "reply": "<short>", "need": false}. Allowed override '
    "keys: title, summary_replace, summary_extra, hidden_sections, section_notes, "
    "added_findings, column_labels, finding_edits, table_edits. table_edits restructures a "
    "table: {\"<caption>\": {\"remove_columns\":[...], \"add_columns\":[{\"header\":\"\",\"value\":\"\"}], "
    "\"remove_rows\":[<1-based>], \"add_rows\":[[\"cell\",...]]}}. Reference only section titles, "
    "table captions, columns, and finding links you are told exist. To add a finding you need "
    "its severity and category — if missing, set need:true and ask."
)


def _load_exec_instructions() -> str:
    try:
        return _EXEC_INSTRUCTIONS_PATH.read_text(encoding="utf-8")
    except OSError:
        return _EXEC_INSTRUCTIONS_DEFAULT


def _exec_report_surface(eng: dict, runs: list[dict], findings: list[dict],
                         overrides: dict | None = None,
                         include: set[str] | None = None) -> dict:
    """Section titles + table captions actually present in the rendered exec report.
    Built with NO overrides so the full catalog of editable sections/tables is always
    referenceable — used both to ground the editor LLM and to validate its output.

    `include` (a set of section-picker ids) scopes the surface to the currently-SELECTED
    sections, so the Scribe only sees/edits what the operator chose to include."""
    page = _build_exec_report_html(eng, runs, findings, overrides=overrides or {},
                                   include=include)
    secs = [html.unescape(t).strip()
            for t in re.findall(r"<section class='xsec' id='xs\d+'><h2>\d+\.\s*([^<]+)</h2>", page)]
    caps = sorted({html.unescape(c).strip()
                   for c in re.findall(r"<tr class='tcap'><th colspan='\d+'>([^<]+)</th>", page)})
    # Per-table column headers (for table_edits add/remove-column references).
    table_headers: dict[str, list[str]] = {}
    for m in re.finditer(r"<tr class='tcap'><th colspan='\d+'>([^<]+)</th></tr><tr>(.*?)</tr>", page, re.DOTALL):
        cap = html.unescape(m.group(1)).strip()
        hs = [html.unescape(h).strip() for h in re.findall(r"<th>([^<]*)</th>", m.group(2))]
        table_headers.setdefault(cap, hs)
    # Editable auto-generated findings (dork + verified), keyed by link, for finding_edits.
    verified = [f for f in findings if f.get("source") == "dork_verified"]
    dorks = [f for f in findings if f.get("source") in ("dork", "dorks")]
    finds = [{"link": i["link"], "title": i["title"], "severity": i["severity"], "category": i["category"]}
             for i in _collect_dork_items(dorks, verified)]
    return {"sections": secs, "tables": caps, "findings": finds, "table_headers": table_headers}


def _validate_exec_overrides(ov: dict, surface: dict) -> dict:
    """Boundary validation of LLM-produced overrides: whitelist keys, drop references to
    sections/tables that do not exist, and clamp finding severity/category."""
    ov = clean_overrides(ov)
    secs = set(surface.get("sections") or [])
    caps = set(surface.get("tables") or [])
    if "hidden_sections" in ov:
        ov["hidden_sections"] = [s for s in ov["hidden_sections"] if s in secs]
        if not ov["hidden_sections"]:
            ov.pop("hidden_sections")
    if "section_notes" in ov:
        ov["section_notes"] = {k: v for k, v in ov["section_notes"].items() if k in secs and v}
        if not ov["section_notes"]:
            ov.pop("section_notes")
    if "column_labels" in ov:
        ov["column_labels"] = {cap: m for cap, m in ov["column_labels"].items()
                               if cap in caps and isinstance(m, dict) and m}
        if not ov["column_labels"]:
            ov.pop("column_labels")
    if "added_findings" in ov:
        cleaned = []
        for it in ov["added_findings"]:
            if not isinstance(it, dict) or not (it.get("what_it_is") or it.get("link")):
                continue
            what, link = str(it.get("what_it_is", "")), str(it.get("link", ""))
            cleaned.append({**it,
                            "severity": normalize_severity(it.get("severity")),
                            "category": normalize_category(it.get("category"), what, link)})
        if cleaned:
            ov["added_findings"] = cleaned
        else:
            ov.pop("added_findings")
    if "finding_edits" in ov:
        # Match on the normalized link (apply path normalizes both sides too), so a
        # non-canonical link form from the LLM still validates instead of vanishing.
        known = {_norm_url(f["link"]) for f in (surface.get("findings") or [])}
        fe = {}
        for k, v in ov["finding_edits"].items():
            if _norm_url(k) not in known or not isinstance(v, dict):
                continue
            e = {}
            if v.get("hidden"):
                e["hidden"] = True
            if v.get("severity"):
                e["severity"] = normalize_severity(v["severity"])
            if v.get("text"):
                e["text"] = str(v["text"])
            if e:
                fe[k] = e
        if fe:
            ov["finding_edits"] = fe
        else:
            ov.pop("finding_edits")
    if "table_edits" in ov:
        te_out = {}
        for cap, spec in ov["table_edits"].items():
            if cap not in caps or not isinstance(spec, dict):
                continue
            clean: dict = {}
            if isinstance(spec.get("remove_columns"), list):
                rc = [str(x) for x in spec["remove_columns"] if str(x)]
                if rc:
                    clean["remove_columns"] = rc
            if isinstance(spec.get("add_columns"), list):
                ac = [{"header": str(c.get("header", "")), "value": str(c.get("value", ""))}
                      for c in spec["add_columns"] if isinstance(c, dict) and c.get("header")]
                if ac:
                    clean["add_columns"] = ac
            if isinstance(spec.get("remove_rows"), list):
                rr = [int(x) for x in spec["remove_rows"] if str(x).lstrip("-").isdigit()]
                if rr:
                    clean["remove_rows"] = rr
            if isinstance(spec.get("add_rows"), list):
                ar = [[str(x) for x in r] for r in spec["add_rows"] if isinstance(r, list)]
                if ar:
                    clean["add_rows"] = ar
            if clean:
                te_out[cap] = clean
        if te_out:
            ov["table_edits"] = te_out
        else:
            ov.pop("table_edits")
    return ov


def _exec_chat_system(instructions: str, current: dict, surface: dict) -> str:
    """Assemble the system prompt: steering instructions + the report's real editable
    surface + the analyst's edits so far."""
    secs = "\n- ".join(surface.get("sections") or ["(none)"])
    th = surface.get("table_headers") or {}
    if th:
        tbl_lines = "\n- ".join(f"{cap}  [columns: {', '.join(hdrs)}]" for cap, hdrs in th.items())
    else:
        tbl_lines = "\n- ".join(surface.get("tables") or ["(none)"])
    finds = surface.get("findings") or []
    find_lines = "\n- ".join(f"[{f['severity']}] {f['title']} — {f['link']}" for f in finds[:40]) or "(none)"
    return (f"{instructions}\n\n"
            "## Current report state\n"
            f"Sections present (reference these exact titles):\n- {secs}\n\n"
            "Tables (caption + current columns) — rename via column_labels, restructure via "
            f"table_edits:\n- {tbl_lines}\n\n"
            "Auto-generated findings you may edit via finding_edits (key = the link):\n"
            f"- {find_lines}\n\n"
            "Overrides applied so far (already in effect — do NOT repeat them):\n"
            f"{json.dumps(current, indent=2)}\n\n"
            "## How to answer (IMPORTANT — read carefully)\n"
            "Reply in TWO parts, in this exact order:\n"
            "1. A short plain-text sentence to the operator describing what you changed.\n"
            "2. A line containing exactly ===PATCH=== followed by a JSON object holding ONLY "
            "the override keys you are CHANGING this turn — a patch, not the whole set. For a "
            "dict field (column_labels, finding_edits, table_edits) include only the entries "
            "you touch; the rest are preserved. Set a key (or sub-key) to null to REMOVE that "
            "override. Small scalar/list fields (title, hidden_sections) should be given in "
            "full when changed. If nothing needs changing, use {} . If you need clarification, "
            'use {"need": true} and put your question in the plain-text part.\n'
            "Example:\n"
            "Renamed the first column and hid the appendix.\n"
            '===PATCH===\n{"column_labels": {"Host|Status": "Asset|State"}, '
            '"hidden_sections": ["Appendix"]}')


def _parse_chat_json(content: str) -> Optional[dict]:
    content = (content or "").strip()
    s, e = content.find("{"), content.rfind("}")
    if s == -1 or e == -1 or e < s:
        return None
    try:
        data = json.loads(content[s:e + 1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


_PATCH_SENTINEL = "===PATCH==="


def _unwrap_patch(p: Optional[dict]) -> Optional[dict]:
    """Normalize a parsed answer to a flat patch. The new format is already flat (override
    keys at top level). A model that emits the old whole-object shape — everything nested
    under `overrides` — is unwrapped to the flat form so both work."""
    if not isinstance(p, dict):
        return None
    if isinstance(p.get("overrides"), dict):
        flat = dict(p["overrides"])
        if p.get("need") is not None:
            flat["need"] = p["need"]
        return flat
    return p


def _split_reply_patch(full: str) -> tuple[str, Optional[dict]]:
    """Split a scribe answer into (reply_text, patch_dict). The model is asked to write a
    plain-text reply, then `===PATCH===`, then a JSON patch. Falls back gracefully: if there
    is no sentinel we parse a JSON object anywhere (old whole-object format), and its `reply`
    field becomes the reply text."""
    if _PATCH_SENTINEL in full:
        reply, _, tail = full.partition(_PATCH_SENTINEL)
        return reply.strip(), _unwrap_patch(_parse_chat_json(tail))
    parsed = _parse_chat_json(full)
    if parsed is not None:
        return str(parsed.get("reply", "")).strip(), _unwrap_patch(parsed)
    return full.strip(), None


def _merge_override_patch(current: dict, patch: dict) -> dict:
    """Apply a patch to the current overrides. Top-level dict values merge one level deep
    (so `finding_edits: {link: {...}}` updates just that entry); everything else replaces.
    A null value removes the key (or, inside a dict field, the sub-key) — lets the scribe
    undo an edit without re-sending the whole set."""
    import copy
    merged = copy.deepcopy(current) if isinstance(current, dict) else {}
    for k, v in (patch or {}).items():
        if k in ("reply", "need"):
            continue
        if v is None:
            merged.pop(k, None)
        elif isinstance(v, dict) and isinstance(merged.get(k), dict):
            for sk, sv in v.items():
                if sv is None:
                    merged[k].pop(sk, None)
                else:
                    merged[k][sk] = sv
            if not merged[k]:
                merged.pop(k, None)
        else:
            merged[k] = v
    return merged


async def _stream_model(msgs):
    """Yield text chunks from the chat model, preferring native streaming and falling back
    to a single buffered call for providers that don't stream (e.g. some local wrappers)."""
    from src.llm.provider import get_chat_model
    model = get_chat_model()
    got = False
    try:
        async for chunk in model.astream(msgs):
            c = getattr(chunk, "content", "")
            if isinstance(c, list):
                c = "".join(str(x) for x in c)
            if c:
                got = True
                yield c
    except Exception:
        if got:
            raise                       # already mid-stream; don't double-emit
        resp = await asyncio.to_thread(model.invoke, msgs)
        c = getattr(resp, "content", resp)
        yield c if isinstance(c, str) else str(c)


class ExecChatRequest(BaseModel):
    engagement_id: str
    message: str
    history: list[dict] = []
    sections: list[str] | None = None   # section-picker ids currently selected (None = all)


class InstructionsRequest(BaseModel):
    content: str


@router.post("/exec-report/chat")
async def exec_report_chat(req: ExecChatRequest):
    """One editing turn, STREAMED. The LLM writes a plain-text reply (streamed to the UI as
    it types) then a JSON PATCH of only the override keys it changes. The patch is merged
    into the current overrides, validated, and persisted. Streams SSE events:
    {type: reply, delta} … then {type: done, reply, need, changed} or {type: error}."""
    from langchain_core.messages import SystemMessage, HumanMessage, AIMessage

    with get_conn() as conn:
        eng = conn.execute("SELECT * FROM engagements WHERE id=?", (req.engagement_id,)).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        runs = conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? ORDER BY started_at DESC",
            (req.engagement_id,)).fetchall()
        findings = conn.execute(
            "SELECT * FROM osint_findings WHERE engagement_id=? ORDER BY created_at DESC",
            (req.engagement_id,)).fetchall()

    eng_d, runs_d = dict(eng), [dict(r) for r in runs]
    finds_d = [dict(f) for f in findings]
    current = load_overrides(req.engagement_id)
    # Validate against the FULL surface so edits the operator made to now-deselected sections
    # survive; ground the LLM on the SELECTED-sections view so it only touches what's chosen.
    include = {s.strip() for s in (req.sections or []) if s and s.strip()} or None
    surface = _exec_report_surface(eng_d, runs_d, finds_d, {})
    view = (_exec_report_surface(eng_d, runs_d, finds_d, {}, include=include)
            if include is not None else surface)
    system = _exec_chat_system(_load_exec_instructions(), current, view)

    msgs = [SystemMessage(content=system)]
    for h in (req.history or [])[-12:]:
        content = str(h.get("content", ""))
        if h.get("role") == "assistant":
            msgs.append(AIMessage(content=content))
        elif h.get("role") == "user":
            msgs.append(HumanMessage(content=content))
    msgs.append(HumanMessage(content=req.message))

    async def event_stream():
        full = ""
        reply_sent = 0                       # chars of the reply already streamed
        try:
            async for piece in _stream_model(msgs):
                full += piece
                # The reply is everything before the patch sentinel. Don't stream a leading
                # JSON blob (a model that ignored the format and answered JSON-first).
                cut = full.find(_PATCH_SENTINEL)
                reply_portion = full if cut == -1 else full[:cut]
                if reply_portion.lstrip().startswith("{"):
                    continue             # looks like raw JSON — buffer, parse at the end
                if len(reply_portion) > reply_sent:
                    yield f"data: {json.dumps({'type': 'reply', 'delta': reply_portion[reply_sent:]})}\n\n"
                    reply_sent = len(reply_portion)
        except Exception as exc:
            log.exception("exec-report chat LLM error")
            yield f"data: {json.dumps({'type': 'error', 'error': f'LLM error: {exc}'[:200]})}\n\n"
            return

        reply, patch = _split_reply_patch(full)
        if patch is None:                    # no usable JSON — show the text, change nothing
            yield f"data: {json.dumps({'type': 'done', 'reply': reply[:2000] or '(no response)', 'need': True, 'changed': False, 'overrides': current})}\n\n"
            return
        if bool(patch.get("need", False)):
            yield f"data: {json.dumps({'type': 'done', 'reply': reply or 'Could you give me a bit more detail?', 'need': True, 'changed': False, 'overrides': current})}\n\n"
            return

        merged = _merge_override_patch(current, patch)
        new_ov = _validate_exec_overrides(merged, surface)
        history2 = (req.history or []) + [
            {"role": "user", "content": req.message},
            {"role": "assistant", "content": reply or "Done."},
        ]
        saved = save_overrides(req.engagement_id, new_ov, history=history2)
        yield f"data: {json.dumps({'type': 'done', 'reply': reply or 'Done.', 'need': False, 'changed': True, 'overrides': saved})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream", headers=_SSE_HEADERS)


@router.get("/exec-report/overrides/{engagement_id}")
async def exec_report_overrides(engagement_id: str):
    """Current overrides + persisted chat history (for the editor modal to reload)."""
    return {"overrides": load_overrides(engagement_id), "history": load_history(engagement_id)}


@router.post("/exec-report/reset/{engagement_id}")
async def exec_report_reset(engagement_id: str):
    """Clear all overrides + history — revert the exec report to its auto-generated form."""
    reset_overrides(engagement_id)
    return {"ok": True, "overrides": {}}


@router.get("/exec-report/instructions")
async def get_exec_instructions():
    """The global, hand-editable steering file for the report editor."""
    return {"content": _load_exec_instructions()}


@router.put("/exec-report/instructions")
async def put_exec_instructions(req: InstructionsRequest):
    _EXEC_INSTRUCTIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
    _EXEC_INSTRUCTIONS_PATH.write_text(req.content, encoding="utf-8")
    return {"ok": True}


@router.get("/report/run/{run_id}")
async def osint_run_report(run_id: int, request: Request):
    """Render a styled HTML OSINT report for a SINGLE scan run — only that scan's
    findings (the per-scan history entries open via this)."""
    params = dict(request.query_params)
    want_print = params.pop("print", "") in ("1", "true", "yes")
    # Redact secrets before export (default ON) — popped before `theme = params`.
    redact = params.pop("redact", "1") not in ("0", "false", "no")
    theme = params
    with get_conn() as conn:
        run = conn.execute("SELECT * FROM osint_runs WHERE id=?", (run_id,)).fetchone()
        if not run:
            raise HTTPException(status_code=404, detail="Scan not found")
        eng = conn.execute(
            "SELECT * FROM engagements WHERE id=?", (run["engagement_id"],)
        ).fetchone()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")

    # Scope strictly to this scan: just the one run, no engagement-level manual
    # findings or commands.
    page = _build_report_html(
        dict(eng), [dict(run)], [], commands=[], theme=theme, want_print=want_print,
        redact=redact,
    )

    def _stream():
        yield page

    return StreamingResponse(
        _stream(),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="osint_scan_{run_id}.html"'},
    )


@router.delete("/run/{run_id}")
async def osint_delete_run(run_id: int):
    """Delete a scan run (and therefore its report) from the engagement history.
    Removes the scan's findings so a fresh scan starts clean."""
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM osint_runs WHERE id=?", (run_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Scan not found")
    return {"deleted": run_id}


