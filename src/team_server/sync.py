"""Sync this Hannibal client's findings + command log up to the remote Command Post.

Reads THIS instance's own data via the existing stores (findings_store, audit_trail),
maps it to the Command Post wire form, and pushes over mTLS in idempotent batches.
Persists a per-engagement last-result row (ts_sync_state) so the UI can show status.
This instance is a CLIENT — it never hosts a hub or manages the roster.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from src import findings_store, team_findings_store
from src.config import CommandPostConfig
from src.database import get_conn
from src.findings_store import _fp
from src.safeguards import audit_trail
from src.team_server import audit_tip
from src.team_server.client import PushClient, PushError

BATCH = 500

# Per-finding ceiling on the pulled `data` blob (a teammate carrier finding can carry a
# ~160KB host blob incl. a screenshot thumbnail); over this the blob is dropped to '{}' on
# ingest, keeping the metadata, so the local mirror can't be bloated by many carriers.
_MAX_TEAM_DATA_BYTES = 262144

# Local finding-row keys folded into the CP `data` blob — everything the wire form
# doesn't carry as a top-level field, so the operator's enrichment reaches the CP.
_DATA_KEYS = ("endpoint", "category", "description", "remediation", "evidence",
              "command", "cvss", "epss", "cve_ids", "cwe", "refs",
              "attack_technique_id", "exploitable", "verified", "first_seen",
              "created_at")


@dataclass
class SyncResult:
    read: int = 0
    pushed: int = 0
    replayed: int = 0
    commands: int = 0
    audit: int = 0
    delta: dict = field(default_factory=lambda: {"new": 0, "updated": 0, "operators_added": 0})
    ok: bool = False
    message: str = ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _config_problem(cfg: CommandPostConfig) -> str | None:
    """Return a specific, actionable message for an incomplete config, else None."""
    missing = [name for name, val in (
        ("base URL", cfg.base_url), ("operator id", cfg.operator_id),
        ("client cert", cfg.client_cert), ("client key", cfg.client_key),
    ) if not val]
    if missing:
        return "Command Post connection is missing: " + ", ".join(missing) + "."
    # Verifying the CP's server cert against the system trust store never works for a
    # team step-ca — the Team CA path is required unless verification is off (lab only).
    if cfg.verify_tls and not cfg.ca_cert:
        return "Set the Team CA path (or turn Verify TLS off for a trusted lab)."
    return None


def _row_fp(row: dict, engagement_id: str) -> str:
    """The finding's CP fingerprint: the app's own verbatim, else synthesized with the APP's
    _fp (same strip/lower + hash) so a NULL-fp row still dedups against every operator's
    Hannibal. Deterministic — the carrier-finding pick below relies on that."""
    return row.get("fingerprint") or _fp(
        engagement_id, row.get("source") or "", row.get("asset") or "", row.get("title") or "")


def _finding_to_wire(row: dict, engagement_id: str, operator_id: str,
                     tech_by_asset: dict[str, list[str]] | None = None,
                     host_by_asset: dict[str, dict] | None = None,
                     carrier_fps: set[str] | None = None,
                     fp: str | None = None) -> dict:
    # run_once fingerprints each row once for the carrier pick and passes it back in as `fp`
    # so a row isn't hashed twice per sync; a direct/legacy call omits it and we compute here.
    fp = fp if fp is not None else _row_fp(row, engagement_id)
    data = {k: row.get(k) for k in _DATA_KEYS if row.get(k) is not None}
    # Fold in the asset's technology stack (funnel fingerprinter) so the CP asset grid
    # can show + filter each host's tech (wordpress, apache, …). Host-keyed match on the
    # finding's asset; absent tech just omits the field.
    if tech_by_asset:
        tech = tech_by_asset.get((row.get("asset") or "").strip().lower())
        if tech:
            data["tech"] = tech
    # Fold the asset's compact per-host blob (the CP Tactical Bento view) onto ONE carrier
    # finding per asset, not all of them: the blob is per-asset, so duplicating it across
    # every finding would N-fold the wire + CP storage AND churn the idempotency key of every
    # finding whenever any host field changes. The carrier is the asset's lowest-fingerprint
    # finding (deterministic across syncs → stable key; only the carrier re-merges on a host
    # change). tech stays a TOP-LEVEL key (the asset grid reads data["tech"]); host does NOT
    # subsume it. carrier_fps=None (direct/legacy call) attaches to every match, unchanged.
    if host_by_asset:
        host = host_by_asset.get((row.get("asset") or "").strip().lower())
        if host and (carrier_fps is None or fp in carrier_fps):
            data["host"] = host
    # Retraction propagation (CP gap #1): a finding retracted on HC is still pushed, but
    # flagged withdrawn so the CP can hide it instead of showing stale intel. A finding is
    # withdrawn when it is deactivated, marked false-positive, or marked out-of-scope —
    # exactly the flags findings_store.list_findings(active_only) filters on. Always emitted
    # (defaults False/"") so the legacy carrier_fps=None path and existing tests still hold.
    _fp_flag = bool(row.get("false_positive"))
    _oos_flag = bool(row.get("out_of_scope"))
    _inactive = not row.get("active", 1)
    _withdrawn = _fp_flag or _oos_flag or _inactive
    _reason = ("false_positive" if _fp_flag else
               "out_of_scope" if _oos_flag else
               "inactive" if _inactive else "")
    return {
        "engagement_id": engagement_id,
        "fingerprint": fp,
        "source": row.get("source") or "",
        "severity": row.get("severity") or "info",
        "title": row.get("title") or "",
        "asset": row.get("asset") or "",
        "operator_id": operator_id,
        # Withdrawal signal + a monotonic status stamp; both fold into the idempotency key
        # (wire.idempotency_key) so active -> withdrawn -> re-active are distinct events.
        "withdrawn": _withdrawn,
        "withdrawn_reason": _reason,
        "status_updated_at": row.get("status_updated_at") or "",
        # last_seen is folded into the CP idempotency key (wire.idempotency_key), so it
        # MUST be stable across syncs of an unchanged finding. A real timestamp (last_seen
        # or created_at) is stable; a synthesized fallback must be a FIXED value — never
        # a per-sync _now(), which would mint a fresh key every push and make the CP
        # re-merge the same finding forever (delta[updated]++ + a new event row each time).
        # Empty string matches what the CP substitutes its own _now() for on display,
        # while keeping the key deterministic (and matches the operator-agent prototype).
        "last_seen": row.get("last_seen") or row.get("created_at") or "",
        "data": data,
    }


def _scope_to_meta(name, raw) -> dict:
    """Map an engagements row (name + scope_json) to the /v1/meta display fields,
    mirroring the engagement route's row→response mapping."""
    scope = json.loads(raw) if isinstance(raw, str) else (raw or {})
    if not isinstance(scope, dict):
        scope = {}
    return {
        "engagement_name": name or "",
        "engagement_type": scope.get("engagement_type") or "",
        "engagement_phase": scope.get("current_phase", "recon"),
    }


def _read_engagement_meta(engagement_id: str) -> dict | None:
    """One engagement's display metadata for the CP switcher cards. Best-effort: a
    locked/missing table, an absent row, or corrupt scope_json yields None."""
    try:
        with get_conn() as conn:
            row = conn.execute(
                "SELECT name, scope_json FROM engagements WHERE id=?",
                (engagement_id,)).fetchone()
        if row is None:
            return None
        return _scope_to_meta(row["name"], row["scope_json"])
    except Exception:
        return None


def _read_all_engagement_meta() -> list[tuple[str, dict]]:
    """(engagement_id, display-metadata) for EVERY local engagement, so a sync pushes
    metadata for all of them — every enrolled engagement's CP card shows its name +
    type/phase badges, not only the one being synced. Best-effort: any error → []."""
    try:
        with get_conn() as conn:
            rows = conn.execute("SELECT id, name, scope_json FROM engagements").fetchall()
        return [(row["id"], _scope_to_meta(row["name"], row["scope_json"])) for row in rows]
    except Exception:
        return []


# Per-command OUTPUT cap on the command-log wire. Matches the CP's audit display cap: the asset
# card shows the same bounded copy the Audit tab does, and the untruncated output still reaches
# the CP inside the full audit push (encrypted, under the hash chain).
CMD_OUTPUT_WIRE_CAP = 8000


def _command_to_wire(row: dict) -> dict:
    output = str(row.get("output") or "")
    return {
        "ts": row.get("timestamp") or "",
        "agent_name": row.get("agent_name") or "",
        "command": row.get("command") or "",
        "target": row.get("target") or "",
        "target_host": row.get("target_host") or "",
        "target_ip": row.get("target_ip") or "",
        "target_url": row.get("target_url") or "",
        "exit_code": row.get("exit_code"),
        "blocked": row.get("event_type") == "blocked",
        "output": output[:CMD_OUTPUT_WIRE_CAP],
        "output_full_len": len(output),
    }


def _read_full_audit(engagement_id: str) -> list[dict]:
    """The operator's FULL local audit_log for one engagement, EVERY event_type and column,
    ordered by id ASC (arrival order) — the wire form for POST /v1/audit. The full ordered
    log MUST be pushed each sync (not a delta): the CP recomputes the batch tip from an empty
    chain and the badge re-verifies against the STORED chain tip, so the signed tip only
    matches the CP's held chain when the whole log is present. Best-effort: a locked/missing
    table yields [] and the audit push is simply skipped."""
    try:
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT event_type, agent_name, command, target, output, exit_code, "
                "source_ip, timestamp FROM audit_log WHERE engagement_id=? ORDER BY id ASC",
                (engagement_id,)).fetchall()
    except Exception:
        return []
    return [{
        "ts": r["timestamp"] or "",
        "event_type": r["event_type"] or "",
        "agent_name": r["agent_name"] or "",
        "command": r["command"] or "",
        "target": r["target"] or "",
        "output": r["output"] or "",
        "exit_code": r["exit_code"],
        "source_ip": r["source_ip"] or "",
    } for r in rows]


def _iter_funnel_nodes(engagement_id: str):
    """Yield (host_lower, data_dict) for each active-recon funnel node of an engagement.
    Best-effort and lazy: a DB error yields nothing; a row with a blank host or corrupt/non-dict
    JSON is skipped. The SINGLE funnel read that every push-time enrichment map is built from —
    so a sync scans active_funnel_nodes once, not once per map."""
    try:
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT value, data_json FROM active_funnel_nodes WHERE engagement_id=?",
                (engagement_id,)).fetchall()
    except Exception:
        return
    for row in rows:
        value = (row["value"] or "").strip().lower()
        if not value:
            continue
        try:
            data = json.loads(row["data_json"] or "{}")
        except (ValueError, TypeError):
            continue
        if isinstance(data, dict):
            yield value, data


def _tech_of_node(data: dict) -> list[str]:
    """Detected-technology labels from a funnel node's data (technologies|tech), cleaned."""
    techs = data.get("technologies") or data.get("tech") or []
    if isinstance(techs, str):
        techs = [techs]
    return [str(t).strip() for t in techs if str(t).strip()]


def _tech_by_asset(engagement_id: str) -> dict[str, list[str]]:
    """Host -> detected technologies, lower-cased to match a finding's `asset`. The tech half
    of _funnel_maps: production builds both maps in one scan via _funnel_maps, so this is a
    focused single-map accessor (callers/tests wanting only tech). Best-effort: errors yield {}."""
    return _funnel_maps(engagement_id)[0]


# ── per-asset host blob (data["host"] — the CP Tactical Bento view) ───────────

# The blob has TWO tiers. The CURATED fields below drive the bento boxes (compact, normalized,
# scrubbed). Then `extra` carries EVERYTHING ELSE the funnel node knows, raw, so the CP has
# literal parity with the funnel. Two keys never leave this box under any tier: the local
# screenshot PATH (reduced to a bool) and the internal/transient bookkeeping in _HOST_DROP.
_HOST_STR_KEYS = ("scheme", "title", "server", "ip", "ptr",
                  "net_asn", "net_org", "hosting", "os")
_HOST_STR_CAP = 300          # per-string char ceiling
_HOST_BLOB_MAX = 163840      # ~160KB serialized ceiling (room for one screenshot thumbnail)
# Optional CURATED fields shed (in THIS order) if the blob is STILL over the ceiling after the
# raw `extra` tier has been trimmed. `shot` (the screenshot thumbnail) is the heaviest single
# field and the most expendable, so it sheds FIRST — keep the security/tls data over the image.
_HOST_HEAVY_ORDER = ("shot", "tls", "headers", "shodan", "security", "version_cves",
                     "fingerprints", "ports")
_SHOT_MAX_PX = 480           # thumbnail long-edge cap
_SHOT_MAX_BYTES = 90000      # skip a thumbnail bigger than this rather than bloat the wire
# Keys already represented by a curated field above — excluded from `extra` so it doesn't
# duplicate them (technologies rides its own data["tech"] channel).
_HOST_CONSUMED = frozenset((
    "scheme", "title", "server", "ip", "ptr", "net_asn", "net_org", "hosting", "os",
    "http_status", "open_ports", "tls", "fingerprints", "headers", "resp_headers", "shodan",
    "version_cves", "security", "login_panel", "waf", "cdn_name", "screenshot", "technologies",
))
# Internal / transient / heavy-image keys that must NEVER reach the CP: the probe + header-capture
# flags, the operator's field-edit overlay (already applied to the live fields), and per-path fuzz
# SCREENSHOTS (paths/bytes useless to the CP and potentially huge).
_HOST_DROP = frozenset(("_probed", "_hdr_capture_done", "overrides", "fuzz_shots"))


def _cap_value(v, _depth: int = 0):
    """Depth/size-bounded copy of an arbitrary funnel value for the raw `extra` tier: strings
    capped, lists/dicts truncated in length, nesting bounded — so one giant scan blob can't
    make the wire payload unbounded (the overall blob is still size-guarded on top of this)."""
    if isinstance(v, str):
        return v[:2000]
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return v
    if _depth >= 6:
        return str(v)[:2000]
    if isinstance(v, list):
        return [_cap_value(x, _depth + 1) for x in v[:200]]
    if isinstance(v, dict):
        return {str(k)[:120]: _cap_value(val, _depth + 1) for k, val in list(v.items())[:100]}
    return str(v)[:2000]


def _screenshot_thumb(engagement_id: str, filename: str) -> str | None:
    """A small JPEG thumbnail of the host's screenshot as a base64 data URI, so the CP can SHOW
    it (the CP can't reach the operator's box). Reads data/screenshots/<eng>/<file>, downscales to
    _SHOT_MAX_PX and re-encodes JPEG. Best-effort: missing file / no Pillow / oversized result all
    yield None (the CP falls back to a 'captured' flag). Never raises."""
    if not engagement_id or not filename:
        return None
    try:
        import base64
        import io
        from pathlib import Path
        from PIL import Image
        from src.safeguards import artifact_store
        p = Path("data/screenshots") / engagement_id / str(filename)
        if not p.is_file():
            return None
        # Screenshots may be encrypted at rest — decrypt in memory before PIL. Legacy plaintext
        # passes through; a locked vault (SecretsError) is caught below -> None (CP shows the
        # 'captured' flag without a thumbnail), so sync never raises.
        raw = artifact_store.read_bytes(p)
        if raw is None:
            return None
        img = Image.open(io.BytesIO(raw))
        img = img.convert("RGB")
        img.thumbnail((_SHOT_MAX_PX, _SHOT_MAX_PX * 4))   # long-edge cap; tall pages allowed
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=55, optimize=True)
        raw = buf.getvalue()
        if len(raw) > _SHOT_MAX_BYTES:
            return None
        return "data:image/jpeg;base64," + base64.b64encode(raw).decode("ascii")
    except Exception:
        return None


def _host_blob(data: dict, engagement_id: str | None = None) -> dict:
    """Build ONE host blob from a funnel node's `data` for the CP. TWO tiers: the CURATED fields
    (compact/normalized — version_cves->CVE-id strings, fingerprints->labels, security->grade+notes,
    tls/headers/shodan capped, screenshot->bool + a `shot` thumbnail) drive the bento boxes; then
    `extra` carries every OTHER node key raw (bounded per _cap_value) so the CP has literal parity
    with the funnel. The screenshot PATH and the _HOST_DROP internals NEVER leave this box. Over the
    ceiling the `shot` sheds first, then the largest `extra` sub-keys, then the curated heavies.
    Pure given the FS. `engagement_id` (when supplied) enables the screenshot thumbnail."""
    blob: dict = {}
    for k in _HOST_STR_KEYS:
        v = data.get(k)
        if v not in (None, "", [], {}):
            blob[k] = str(v)[:_HOST_STR_CAP]
    status = data.get("http_status")
    if status is not None:
        try:
            blob["http_status"] = int(status)
        except (TypeError, ValueError):
            pass
    # ports: normalize the nmap open_ports rows → [{port:int, service?, version?}]
    ports: list[dict] = []
    for p in (data.get("open_ports") or []):
        if not isinstance(p, dict):
            continue
        try:
            entry = {"port": int(p.get("port"))}
        except (TypeError, ValueError):
            continue
        for f in ("service", "version"):
            val = p.get(f)
            if val:
                entry[f] = str(val)[:120]
        ports.append(entry)
    if ports:
        blob["ports"] = ports[:100]
    # tls: pass through (a cert summary is already compact), capped by the size guard below.
    tls = data.get("tls")
    if isinstance(tls, dict) and tls:
        blob["tls"] = tls
    # fingerprints: the funnel stores identity records ({product, role, ...}); reduce to a flat,
    # deduped list of product/name LABELS the CP renders as chips (never the raw provenance dicts).
    fps = data.get("fingerprints")
    if isinstance(fps, list):
        labels: list[str] = []
        seen_fp: set[str] = set()
        for f in fps:
            if not isinstance(f, dict):
                continue
            lab = f.get("product") or f.get("name") or f.get("label")
            lab = str(lab or "").strip()[:120]
            if lab and lab.lower() not in seen_fp:
                seen_fp.add(lab.lower())
                labels.append(lab)
        if labels:
            blob["fingerprints"] = labels[:30]
    # headers: pass through, <=40 keys, values length-capped (funnel key is resp_headers).
    hdr = data.get("headers") or data.get("resp_headers")
    if isinstance(hdr, dict) and hdr:
        kept = {str(k)[:80]: str(v)[:200] for k, v in list(hdr.items())[:40]}
        if kept:
            blob["headers"] = kept
    # shodan: whitelist org + hostnames/ports/vulns (vulns capped hard at 30).
    shodan = data.get("shodan")
    if isinstance(shodan, dict):
        sh: dict = {}
        if shodan.get("org"):
            sh["org"] = str(shodan["org"])[:_HOST_STR_CAP]
        for k in ("hostnames", "ports", "vulns"):
            v = shodan.get(k)
            if isinstance(v, list) and v:
                sh[k] = v[:30]
        if sh:
            blob["shodan"] = sh
    # version_cves: the funnel stores provenance dicts ({product, version, cves:[{cve_id,...}]}).
    # Reduce to a flat, deduped, sorted list of CVE-id STRINGS the CP renders as chips (the nested
    # per-product cve dicts — descriptions, cvss — are internal and would bust the size cap).
    vcves = data.get("version_cves")
    if isinstance(vcves, list):
        ids: set[str] = set()
        exploited: set[str] = set()
        trending: set[str] = set()
        for p in vcves:
            if not isinstance(p, dict):
                continue
            for c in (p.get("cves") or []):
                cid = (c.get("cve_id") if isinstance(c, dict) else c) or ""
                cid = str(cid).strip().upper()
                if cid:
                    ids.add(cid)
                    if isinstance(c, dict):
                        if c.get("exploited"):
                            exploited.add(cid)
                        if c.get("trending"):
                            trending.add(cid)
        if ids:
            blob["version_cves"] = sorted(ids)[:50]
            # Compact id-subsets of the exploit-activity signals so the CP can flag them without
            # the full per-CVE dicts (which would bust the blob size cap). Capped small + omitted
            # when empty; trending is point-in-time (the CP renders it as such).
            if exploited:
                blob["version_cves_exploited"] = sorted(exploited)[:25]
            if trending:
                blob["version_cves_trending"] = sorted(trending)[:25]
    # security: compact security-header posture (grade + the missing/weak notes) — NOT the full
    # `present` map, which just mirrors headers. login_panel: bool. waf: the WAF/CDN label.
    sec = data.get("security")
    if isinstance(sec, dict) and sec:
        s: dict = {}
        if sec.get("grade"):
            s["grade"] = str(sec["grade"])[:2]
        for k in ("missing", "weak", "cookie_issues"):
            v = sec.get(k)
            if isinstance(v, list) and v:
                s[k] = [str(x)[:160] for x in v[:15]]
        if sec.get("cors"):
            s["cors"] = str(sec["cors"])[:120]
        if s:
            blob["security"] = s
    if data.get("login_panel"):
        blob["login_panel"] = True
    # waf: the funnel stores it as match_signatures' list (kept as a list for scoring) OR the
    # cdn_name string. Normalize to a single label so the CP shows "cloudflare", not "['cloudflare']".
    waf = data.get("waf") or data.get("cdn_name")
    if isinstance(waf, (list, tuple)):
        waf = ", ".join(str(x).strip() for x in waf if str(x).strip())
    if waf:
        blob["waf"] = str(waf)[:120]
    if data.get("screenshot"):
        blob["screenshot"] = True          # flag: a screenshot exists (never the local path)
        # And, when we know the engagement, a small JPEG thumbnail so the CP can display it.
        if engagement_id:
            uri = _screenshot_thumb(engagement_id, data.get("screenshot"))
            if uri:
                blob["shot"] = uri
    # ── full parity: every OTHER key the funnel node carries, raw (bounded) ──────────────────
    # The curated fields above render the bento; `extra` gives the CP literal parity with the
    # funnel — ai_type, operator_type, score/score_breakdown, final_url, jarm, the web-port
    # summary, and the loud per-host scan blobs (nuclei/nikto/ferox/fuzz/paths/host_scripts/
    # scans). Internal/transient/heavy-image keys are dropped; each value is depth+size bounded.
    extra: dict = {}
    for k, v in data.items():
        if k in _HOST_CONSUMED or k in _HOST_DROP:
            continue
        if v in (None, "", [], {}):
            continue
        extra[str(k)[:120]] = _cap_value(v)
    if extra:
        blob["extra"] = extra
    # Size guard: keep the wire/CP-storage bounded. First shed the largest raw `extra` sub-keys
    # (loud scan blobs), THEN the curated heavy fields, until the blob fits. Per-key `extra` sizes
    # are computed ONCE (largest-first) rather than re-serialized every drop.
    def _oversize() -> bool:
        return len(json.dumps(blob, separators=(",", ":"), default=str)) > _HOST_BLOB_MAX
    if blob.get("extra") and _oversize():
        by_size = sorted(blob["extra"], reverse=True,
                         key=lambda k: len(json.dumps(blob["extra"][k], default=str)))
        for k in by_size:
            if not _oversize():
                break
            blob["extra"].pop(k, None)
        if not blob["extra"]:
            blob.pop("extra", None)
    for heavy in _HOST_HEAVY_ORDER:
        if not _oversize():
            break
        blob.pop(heavy, None)
    return blob


def _host_of_node(data: dict, engagement_id: str | None = None) -> dict:
    """The compact host blob for one funnel node, guarded (a bad node yields {}, never raises).
    `engagement_id` enables the screenshot thumbnail."""
    try:
        return _host_blob(data, engagement_id)
    except Exception:
        return {}


def _host_by_asset(engagement_id: str) -> dict[str, dict]:
    """Host -> compact host blob (the CP Tactical Bento detail view), lower-cased to match a
    finding's `asset`. The host half of _funnel_maps (the single-scan builder); kept as a
    focused single-map accessor. Best-effort: any DB/JSON error yields {} and the push proceeds."""
    return _funnel_maps(engagement_id)[1]


def _funnel_maps(engagement_id: str) -> tuple[dict[str, list[str]], dict[str, dict]]:
    """Build BOTH push-time enrichment maps — (tech_by_asset, host_by_asset) — from a SINGLE
    scan of active_funnel_nodes, so run_once doesn't read + json-parse the table twice per push.
    Best-effort throughout: a DB error yields ({}, {})."""
    tech: dict[str, list[str]] = {}
    host: dict[str, dict] = {}
    for value, data in _iter_funnel_nodes(engagement_id):
        clean = _tech_of_node(data)
        if clean:
            tech[value] = clean
        blob = _host_of_node(data, engagement_id)
        if blob:
            host[value] = blob
    return tech, host


def _chunk(items: list, n: int):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _client_for(cfg: CommandPostConfig) -> PushClient:
    return PushClient(cfg.base_url, client_cert=cfg.client_cert,
                      client_key=cfg.client_key, ca_cert=cfg.ca_cert,
                      verify_tls=cfg.verify_tls)


def test_connection(cfg: CommandPostConfig) -> dict:
    """Exercise the CP's trust of THIS operator's cert via GET /v1/whoami over mTLS. Returns
    {"status":"ok","operator_id":..., "enrollments":[...]} when the CP accepts the cert;
    {"status":"error","detail":...} on an incomplete config or a CP rejection (untrusted /
    not enrolled). Never raises. Unlike the old /healthz probe this FAILS for a CA-signed-but-
    untrusted or unenrolled cert — the point of the trust check."""
    problem = _config_problem(cfg)
    if problem:
        return {"status": "error", "detail": problem}
    try:
        with _client_for(cfg) as client:
            ident = client.whoami()
    except PushError as e:
        return {"status": "error", "detail": str(e)}
    return {"status": "ok",
            "operator_id": ident.get("operator_id", "") if isinstance(ident, dict) else "",
            "enrollments": ident.get("enrollments", []) if isinstance(ident, dict) else []}


def fetch_engagement_policy(cfg: CommandPostConfig, engagement_id: str) -> dict:
    """The lead's effective sync policy for an engagement, pulled from the CP over mTLS. Modeled
    on fetch_assignments but NEVER raises (the auto-sync loop + /status route depend on this): a
    config problem, transport/PushError, a 404 (older CP without the route), or a malformed body
    all fail OPEN to the engagement-wide default {'mode':'auto','set_by':''} so an unreachable or
    older CP behaves exactly like today. The caller reads set_by to tell a lead-SET policy from
    the unset default (LEAD WINS only when a policy is actually set)."""
    default = {"engagement_id": engagement_id, "mode": "auto",
               "set_by": "", "updated_at": None}
    if _config_problem(cfg):
        return default
    try:
        with _client_for(cfg) as client:
            pol = client.fetch_engagement_policy(engagement_id)
    except PushError as e:
        # Fail open like any other error, but flag a not-enrolled 403 so the auto-sync loop can
        # stop re-probing this engagement every sweep. The manual-mode short-circuit otherwise
        # never reaches the run_once/pull path that populates the loop's _skip set, so a
        # not-enrolled engagement under a manual local default would 403 here forever.
        d = dict(default)
        # ONLY a genuine enrollment 403 flags not_enrolled (→ permanently skipped). The CP's
        # nginx untrusted-cert rejection reads "...not trusted or the operator is not enrolled..."
        # and also contains "not enrolled"; excluding "not trusted" keeps a trust failure (e.g. a
        # dropped/re-minted cert) from being masked as an enrollment gap and skipped until restart.
        m = str(e).lower()
        if "not enrolled" in m and "not trusted" not in m:
            d["not_enrolled"] = True
        return d
    except Exception:
        return default
    if not isinstance(pol, dict):
        return default
    merged = dict(default)
    if pol.get("mode") in ("auto", "manual"):
        merged["mode"] = pol["mode"]
    merged["set_by"] = pol.get("set_by") or ""
    merged["updated_at"] = pol.get("updated_at")
    return merged


def fetch_assignments(cfg: CommandPostConfig,
                      engagement_id: str | None = None) -> list[dict]:
    """Pull this operator's OWN assignments from the CP over mTLS."""
    problem = _config_problem(cfg)
    if problem:
        raise PushError(problem)
    with _client_for(cfg) as client:
        return client.pull_assignments(engagement_id)


def set_assignment_status(cfg: CommandPostConfig, assignment_id: int,
                          status: str) -> dict:
    """Advance one of this operator's assignments (assigned|in_progress|done)."""
    problem = _config_problem(cfg)
    if problem:
        raise PushError(problem)
    with _client_for(cfg) as client:
        return client.set_assignment_status(assignment_id, status)


def fetch_deconfliction(cfg: CommandPostConfig,
                        engagement_id: str | None = None) -> list[dict]:
    """Pull the team deconfliction map (all operators, collisions flagged) for an
    engagement this operator is enrolled in, from the CP over mTLS."""
    problem = _config_problem(cfg)
    if problem:
        raise PushError(problem)
    with _client_for(cfg) as client:
        return client.pull_deconfliction(engagement_id)


def push_all_meta(cfg: CommandPostConfig, only_ids: "Iterable[str] | None" = None) -> int:
    """Push engagement metadata (name/type/phase) to the CP in ONE client, best-effort per
    engagement. The auto-sync sweep calls this ONCE per sweep so the meta fan-out is decoupled
    from any single engagement's findings push (a per-engagement run_once with push_meta=True
    would otherwise redo the whole fan-out N times → O(N^2)). When `only_ids` is given, only those
    engagements' metadata is pushed — the sweep passes the AUTO engagements so a lead-'manual' or
    locally-manual engagement never auto-pushes its metadata. None (default) pushes all local
    engagements. Never raises — a config problem or transport failure yields a count, no exception."""
    if _config_problem(cfg):
        return 0
    allow = set(only_ids) if only_ids is not None else None
    n = 0
    try:
        with _client_for(cfg) as client:
            for _meid, _meta in _read_all_engagement_meta():
                if allow is not None and _meid not in allow:
                    continue
                try:
                    client.push_meta(cfg.operator_id, _meid, _meta)
                    n += 1
                except Exception:
                    pass
    except Exception:
        pass
    return n


def run_once(cfg: CommandPostConfig, engagement_id: str, *,
             push_meta: bool = True, push_audit: bool = True) -> SyncResult:
    """Push this engagement's findings + command log to the CP, persist the result to
    ts_sync_state, and return it. Never raises — every failure (config, DB read, or a
    push error) lands in SyncResult.ok/message so the route returns a clean payload.

    push_meta / push_audit default True (the manual-button behavior). The background auto-sync
    loop passes push_meta=False on all but one engagement per sweep (the meta fan-out covers ALL
    engagements, so doing it once per sweep avoids O(N^2) meta round-trips), and push_audit=False
    when the local audit log is unchanged since the last push (the full log is re-read + re-signed
    each time it's sent, so re-sending an unchanged log every minute is pure waste)."""
    res = SyncResult()
    problem = _config_problem(cfg)
    if problem:
        res.message = problem
        _save(engagement_id, res)
        return res

    findings_pushed = False
    try:
        # Inside the try: a locked/corrupt DB or a bad row must land in the result,
        # not raise a 500 (the route/UI contract is "never raises").
        # active_only=False so RETRACTED findings (deactivated / false-positive /
        # out-of-scope) are pushed too, carrying a withdrawal signal — otherwise a
        # retraction never reaches the CP and the lead keeps seeing stale intel (gap #1).
        rows = findings_store.list_findings(engagement_id, active_only=False)
        tech_map, host_map = _funnel_maps(engagement_id)   # both maps, ONE funnel scan per sync
        # Fingerprint each row ONCE, here: reused for the carrier pick below AND handed to
        # _finding_to_wire, so a row's CP fingerprint is never hashed twice in one sync.
        fps = [_row_fp(r, engagement_id) for r in rows]
        # Pick the carrier finding per asset (lowest fingerprint) so the per-asset host blob is
        # pushed once, not on every finding of the asset. Deterministic across syncs → stable key.
        carrier_fps: set[str] = set()
        if host_map:
            best: dict[str, str] = {}
            for r, fpr in zip(rows, fps):
                a = (r.get("asset") or "").strip().lower()
                if a not in host_map:
                    continue
                if a not in best or fpr < best[a]:
                    best[a] = fpr
            carrier_fps = set(best.values())
        wire = [_finding_to_wire(r, engagement_id, cfg.operator_id, tech_map, host_map,
                                 carrier_fps, fp=fpr)
                for r, fpr in zip(rows, fps)]
        res.read = len(wire)

        with _client_for(cfg) as client:
            # Engagement metadata → CP switcher cards. Pushed for EVERY local engagement
            # (not just the one being synced) so every enrolled engagement's card shows its
            # name + type/phase badges — and UNCONDITIONALLY (even with zero findings). FULLY
            # best-effort PER engagement: a read miss, a 403 (not enrolled for that id), or any
            # push error is swallowed and never fails the accepted findings push below.
            if push_meta:
                for _meid, _meta in _read_all_engagement_meta():
                    try:
                        client.push_meta(cfg.operator_id, _meid, _meta)
                    except Exception:
                        pass

            for batch in _chunk(wire, BATCH):
                r = client.push(cfg.operator_id, engagement_id, batch)
                if r["replayed"]:
                    res.replayed += r["count"]
                    continue
                res.pushed += r["count"]
                for k in res.delta:
                    res.delta[k] += int(r["delta"].get(k, 0))
            findings_pushed = True   # all finding batches accepted by the CP

            # Command log: executed + blocked attempts (so the `blocked` flag is live
            # and the CP sees rejected commands). A failure HERE must not erase the
            # already-accepted findings — report it as a partial success.
            cmds = [_command_to_wire(c) for c in audit_trail.get_audit_log(
                engagement_id, limit=1000, event_types=["executed", "blocked"])]
            res.commands = client.push_activity(cfg.operator_id, engagement_id, cmds)

            # Full, tamper-evident audit-log sync with a Phase-2 signed batch tip. FULLY
            # auxiliary — a signing OR transport failure here must never affect the already-
            # accepted findings, so it is swallowed (findings success is not downgraded).
            # Signing is best-effort inside build_tip_sig: a missing/unsupported key yields
            # tip_sig=None and the batch pushes UNSIGNED rather than failing.
            try:
                entries = _read_full_audit(engagement_id) if push_audit else []
                if entries:
                    tip_sig = audit_tip.build_tip_sig(
                        engagement_id, cfg.operator_id, entries, cfg.client_key)
                    try:
                        res.audit = client.push_audit(
                            cfg.operator_id, engagement_id, entries, tip_sig)
                    except PushError:
                        # A SIGNED-push rejection (e.g. an operator_id/cert-CN mismatch making
                        # the CP-recomputed tip diverge -> 400) must not drop the ENTIRE audit
                        # batch — the entries would ingest fine unsigned. Retry ONCE with no
                        # tip_sig so they still land (the CP dedups, so the partial first
                        # attempt is harmless). A genuine transport failure on the unsigned
                        # retry then falls through to the outer swallow (still non-fatal).
                        if tip_sig is not None:
                            res.audit = client.push_audit(
                                cfg.operator_id, engagement_id, entries, None)
            except Exception:
                pass

        res.ok = True
        res.message = (f"Pushed {res.pushed} findings "
                       f"({res.delta['new']} new, {res.delta['updated']} updated)"
                       f"{f', {res.replayed} already current' if res.replayed else ''}, "
                       f"{res.commands} commands.")
    except PushError as e:
        if findings_pushed:
            # Findings landed; only the command-log push failed. Keep ok=True.
            res.ok = True
            res.message = (f"Pushed {res.pushed} findings "
                           f"({res.delta['new']} new, {res.delta['updated']} updated); "
                           f"command log push failed: {e}")
        else:
            res.ok = False
            res.message = str(e)
    except Exception as e:  # DB read / mapping error → clean result, not a 500
        res.ok = False
        res.message = f"Sync failed while reading local findings: {e}"
    _save(engagement_id, res)
    return res


# ── sync-state persistence (ts_sync_state) ───────────────────────────────────

def _save(engagement_id: str, res: SyncResult) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO ts_sync_state"
            " (engagement_id, last_push_at, read, pushed, replayed, delta_json, ok, message)"
            " VALUES (?,?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id) DO UPDATE SET"
            "  last_push_at=excluded.last_push_at, read=excluded.read,"
            "  pushed=excluded.pushed, replayed=excluded.replayed,"
            "  delta_json=excluded.delta_json, ok=excluded.ok, message=excluded.message",
            (engagement_id, _now(), res.read, res.pushed, res.replayed,
             json.dumps(res.delta), 1 if res.ok else 0, res.message),
        )


def get_status(engagement_id: str) -> dict | None:
    """Last persisted sync result for an engagement, or None if never synced."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM ts_sync_state WHERE engagement_id=?", (engagement_id,),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["ok"] = bool(d["ok"])
        d["delta"] = json.loads(d.pop("delta_json", "{}") or "{}")
        return d


def result_payload(res: SyncResult) -> dict:
    """SyncResult → JSON-safe dict for the route response."""
    return asdict(res)


# ── Team Findings PULL (bidirectional sync, the DOWN half) ────────────────────
# Fetch the CP's merged cross-operator findings for an engagement and mirror them into the
# read-only `team_findings` table so this operator can SEE what teammates found. This path is
# strictly separate from the push path above: it writes ONLY team_findings (never `findings`)
# and calls no push verb, so a pulled teammate finding can never echo back under this cert.


@dataclass
class PullResult:
    pulled: int = 0             # rows the CP returned
    stored: int = 0            # rows written to the local mirror
    withdrawn: int = 0         # of the stored rows, how many are CP-withdrawn (shown marked)
    skipped_oversize: int = 0  # rows whose oversized data blob was trimmed to '{}'
    ok: bool = False
    message: str = ""


def _wire_to_team_finding(engagement_id: str, d: dict) -> dict | None:
    """Inverse of _finding_to_wire for the PULL path: a CP aggregate payload (the _agg_to_dict
    shape) → a team_findings mirror row (native lists + a pre-serialized, size-guarded data_json
    string). Returns None for a non-dict or a row with no fingerprint (the identity). The `data`
    blob is size-guarded: a teammate carrier finding can carry a ~160KB host blob, so a blob over
    _MAX_TEAM_DATA_BYTES is dropped to '{}' (metadata kept) and flagged via '_oversize' so the
    driver can report how many were trimmed. engagement_id is taken from the pull argument, never
    the payload, so a row can't be mislabeled onto another engagement."""
    if not isinstance(d, dict):
        return None
    fp = d.get("fingerprint")
    if not fp:
        return None
    data = d.get("data")
    if not isinstance(data, dict):
        data = {}
    data_json = json.dumps(data, separators=(",", ":"), default=str)
    # Measure BYTES, not code points, against the byte ceiling. (json.dumps defaults to
    # ensure_ascii=True so the two are equal today, but encode() makes the intent explicit and
    # stays correct if a non-ASCII serialization is ever introduced.)
    oversize = len(data_json.encode("utf-8")) > _MAX_TEAM_DATA_BYTES
    if oversize:
        data_json = "{}"

    def _slist(v):
        return [str(x) for x in v] if isinstance(v, list) else []

    return {
        "fingerprint": str(fp),
        "source": d.get("source") or "",
        "severity": d.get("severity") or "info",
        "title": d.get("title") or "",
        "asset": d.get("asset") or "",
        "reported_by": _slist(d.get("reported_by")),
        "first_seen": d.get("first_seen") or "",
        "last_seen": d.get("last_seen") or "",
        "promoted": bool(d.get("promoted")),
        "withdrawn": bool(d.get("withdrawn")),
        "withdrawn_by": _slist(d.get("withdrawn_by")),
        "lead_withdrawn": bool(d.get("lead_withdrawn")),
        "withdrawn_reason": d.get("withdrawn_reason") or "",
        "data_json": data_json,
        "_oversize": oversize,   # driver-only signal; the store ignores unknown keys
    }


def pull_team_findings(cfg: CommandPostConfig, engagement_id: str) -> PullResult:
    """Pull the CP's merged cross-operator findings for an engagement and REPLACE the local
    read-only mirror (team_findings) with the snapshot, so this operator's Hannibal shows what
    teammates found. Never raises — every failure (config, transport, mapping, DB) lands in
    PullResult.ok/message, mirroring run_once. Writes ONLY the team_findings mirror; it calls no
    push verb and never touches the `findings` table, so pulled rows cannot echo back to the CP
    under this operator's cert."""
    res = PullResult()
    # Empty engagement id first (never persist a ts_pull_state row keyed on '') — then the
    # config guard, which has a real engagement_id to key its status row on.
    if not engagement_id:
        res.message = "engagement_id is required."
        return res
    problem = _config_problem(cfg)
    if problem:
        res.message = problem
        _save_pull(engagement_id, res)
        return res
    try:
        with _client_for(cfg) as client:
            raw = client.pull_team_findings(engagement_id)
        mapped = [m for m in (_wire_to_team_finding(engagement_id, d) for d in raw) if m]
        res.pulled = len(raw)
        res.skipped_oversize = sum(1 for m in mapped if m.get("_oversize"))
        res.withdrawn = sum(1 for m in mapped if m.get("withdrawn"))
        res.stored = team_findings_store.replace_engagement(engagement_id, mapped)
        res.ok = True
        res.message = (
            f"Pulled {res.stored} team finding(s)"
            + (f", {res.withdrawn} withdrawn" if res.withdrawn else "")
            + (f", {res.skipped_oversize} oversize blob(s) trimmed"
               if res.skipped_oversize else "")
            + ".")
    except PushError as e:
        res.message = str(e)
    except Exception as e:  # mapping / DB error → clean result, never a 500
        res.message = f"Pull failed: {e}"
    _save_pull(engagement_id, res)
    return res


def _save_pull(engagement_id: str, res: PullResult) -> None:
    """Persist the last pull result to ts_pull_state. Best-effort: a DB error is swallowed so
    the never-raises pull contract holds even if the status write fails."""
    if not engagement_id:
        return
    try:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO ts_pull_state (engagement_id, last_pull_at, count, ok, message)"
                " VALUES (?,?,?,?,?)"
                " ON CONFLICT(engagement_id) DO UPDATE SET"
                "  last_pull_at=excluded.last_pull_at, count=excluded.count,"
                "  ok=excluded.ok, message=excluded.message",
                (engagement_id, _now(), res.stored, 1 if res.ok else 0, res.message))
    except Exception:
        pass


def get_pull_status(engagement_id: str) -> dict | None:
    """Last persisted pull result for an engagement, or None if never pulled."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM ts_pull_state WHERE engagement_id=?", (engagement_id,),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["ok"] = bool(d["ok"])
        return d


def pull_result_payload(res: PullResult) -> dict:
    """PullResult → JSON-safe dict for the route response."""
    return asdict(res)
