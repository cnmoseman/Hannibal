"""Active-funnel per-host node actions — site-type / field overrides, operator intel,
per-host scan-command generation + stored results, screenshot-hits, the per-host nmap,
and the single-node eliminate / reinstate / select catch-all (registered last so the
specific node routes above win the match)."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from fastapi import Body, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from src.database import get_conn
from src.osint.audit_exec import audit_context
from src.osint.active_funnel import get_profile
from src.osint.active_funnel.scoring import score_node
from src.osint.active_funnel.store import load_funnel, save_funnel

from ._router import router
from ._common import _node_dict, _require_engagement

log = logging.getLogger(__name__)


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
        from src.safeguards.redact import redact_command
        log.exception("regenerate-commands failed for %s/%s", engagement_id, value)
        raise HTTPException(status_code=502,
                            detail=f"AI regenerate failed: {type(exc).__name__}: {redact_command(str(exc))[:160]}")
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
            yield f"data: {json.dumps({'type': 'sudo_required', 'stage': 'nmap', 'message': 'The nmap scan runs privileged (SYN / UDP / OS detection). Enter your sudo password to continue.'})}\n\n"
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
                yield f"data: {json.dumps({'type': 'sudo_required', 'stage': 'nmap', 'message': 'sudo password rejected. Re-enter to continue.'})}\n\n"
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


