"""Shared helpers, request models, and constants for the active-funnel API package.

Imported by the route submodules (never the reverse): the per-node / per-state dict
builders, the engagement guard, the stealth + pacing constants, and the request models
for the funnel's top-level routes (per-node request models live beside their routes in
`nodes.py`)."""
from __future__ import annotations

from fastapi import HTTPException
from pydantic import BaseModel

from src.osint.active_funnel import LOUD_STAGES, STAGE_ORDER, Funnel, Stage, get_profile
from src.osint.active_funnel.governor import visual_threads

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


