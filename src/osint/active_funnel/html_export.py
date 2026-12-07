"""Self-contained interactive HTML export of the active-recon funnel.

One standalone .html file that mirrors the live Active tab: the same columns and
stacked-cell format, plus a per-host expander that surfaces EVERY category of data
the funnel gathered (network, web fingerprint, TLS, ports & services, vulnerabilities,
security headers, priority breakdown). Hannibal-branded (accent-tinted crest + wordmark
header, the operator's current theme accent). Host data is embedded inline as JSON and
the gowitness screenshots as base64 data-URIs (large enough to read in the lightbox), so
it sorts / filters / expands and shows screenshots offline with no dependency on a running
Hannibal. Pairs with the Excel export (same scope filters).
"""
from __future__ import annotations

import base64
import html
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from src.osint.active_funnel.xlsx_export import SHOT_ROOT, _thumbnail, filter_nodes

_ACCENT_RE = re.compile(r"^#[0-9a-fA-F]{3,8}$")
_DEFAULT_ACCENT = "#c8862b"                       # signature Hannibal bronze
_CREST_PATH = Path("frontend/src/assets/brand-crest-mono.png")   # monochrome → clean mask
_SHOT_BOX = (1000, 800)                            # full image, embedded for the click-to-open lightbox
_crest_cache: str | None = None


def _b64_png(png: bytes) -> str:
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def _safe_accent(accent: str | None) -> str:
    """Only allow a plain CSS hex colour through — it's interpolated into a stylesheet,
    so anything else is rejected to a safe default (no CSS injection)."""
    a = (accent or "").strip()
    return a if _ACCENT_RE.match(a) else _DEFAULT_ACCENT


def _crest_data_uri() -> str:
    """The Hannibal crest, downscaled and base64-embedded (cached). Used as a CSS mask so
    it renders in the theme accent, not its own colour. Empty if the asset can't be read."""
    global _crest_cache
    if _crest_cache is not None:
        return _crest_cache
    _crest_cache = ""
    try:
        from PIL import Image
        with Image.open(_CREST_PATH) as im:
            im = im.convert("RGBA")
            im.thumbnail((160, 80))
            buf = io.BytesIO()
            im.save(buf, format="PNG")
            _crest_cache = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        _crest_cache = ""
    return _crest_cache


def _paths(raw) -> list:
    """Normalize exposed-path findings (list of {path,status} or bare strings) to strings."""
    out = []
    for p in raw or []:
        if isinstance(p, dict):
            s = p.get("path") or ""
            st = p.get("status")
            out.append(f"{s} ({st})" if st else s)
        elif p:
            out.append(str(p))
    return [s for s in out if s]


def _nuclei(raw) -> list:
    """Nuclei finding names (with severity) from the nuclei blob."""
    out = []
    for f in (raw or {}).get("findings") or []:
        if isinstance(f, dict) and f.get("name"):
            sev = f.get("severity")
            out.append(f"[{sev}] {f['name']}" if sev else f["name"])
    return out


def _cve_meta(d) -> dict:
    """Per-CVE severity metadata for the report's colour-coding, keyed by upper-case CVE id →
    {cvss, severity, category, kev}. Merges two sources so a CVE gets coloured either way:
    the CVSS the keyed-Shodan depth tier collected on its own, overlaid by the richer NVD
    enrichment (severity band + exploit category + CISA-KEV) when the operator ran that step."""
    shodan = d.get("shodan") or {}
    out: dict[str, dict] = {}
    for cid, sc in (shodan.get("cvss") or {}).items():         # keyed-Shodan CVSS (id -> float)
        try:
            out[str(cid).upper()] = {"cvss": float(sc), "severity": None,
                                     "category": None, "kev": False}
        except (TypeError, ValueError):
            pass
    for cid, m in (shodan.get("cve_meta") or {}).items():      # NVD enrichment wins where present
        if isinstance(m, dict):
            out[str(cid).upper()] = {"cvss": m.get("cvss"), "severity": m.get("severity"),
                                     "category": m.get("category"), "kev": bool(m.get("kev")),
                                     # live signals (EPSS / CVE Crowd / CIRCL), shown on hover
                                     "epss": m.get("epss"), "exploited": bool(m.get("exploited")),
                                     "trending": bool(m.get("trending")),
                                     "exploited_by": [str(x) for x in (m.get("exploited_by") or [])
                                                      if x]}
    return out


def _ports(raw) -> list:
    """Open ports (nmap) as 'port banner' strings."""
    out = []
    for p in raw or []:
        if isinstance(p, dict) and p.get("port"):
            banner = p.get("banner") or p.get("service") or ""
            out.append(f"{p['port']} {banner}".strip())
        elif p:
            out.append(str(p))
    return out


def _web_ports(raw, shot_dir) -> list:
    """Every responding WEB port (host-node + port-children) as light per-port summaries, so a host
    answering on more than one port (e.g. 404 on :443 but 200 on :80) shows ALL of them, not just
    the primary. Each port carries its OWN screenshot (base64 data-URI) when one was captured, so
    the report can show every port's shot, not only the primary. Only surfaced when there's more
    than one (a single default port is the primary)."""
    if not isinstance(raw, list) or len(raw) <= 1:
        return []
    out = []
    for p in raw:
        if isinstance(p, dict) and p.get("port"):
            shot = p.get("screenshot")
            data_uri = None
            if shot:
                big = _thumbnail(shot_dir / shot, *_SHOT_BOX)
                if big:
                    data_uri = _b64_png(big[0])
            out.append({"port": p.get("port"), "scheme": p.get("scheme") or "https",
                        "status": p.get("http_status"), "title": p.get("title") or "",
                        "server": p.get("server") or "", "shot": data_uri})
    return out


def _row(node, shot_dir) -> dict:
    """One host as a plain dict for the embedded dataset — the live table's columns plus the
    full per-category detail. Screenshot is a base64 data-URI so the file stays self-contained."""
    d = node.data
    shot = d.get("screenshot")
    data_uri = None       # large image, embedded but only rendered when the operator clicks
    if shot:
        big = _thumbnail(shot_dir / shot, *_SHOT_BOX)
        if big:
            data_uri = _b64_png(big[0])
    shodan = d.get("shodan") or {}
    tls = d.get("tls") or {}
    sec = d.get("security") or {}
    return {
        "host": node.value,
        "stage": node.stage.value,
        "alive": node.alive,
        "selected": node.selected,
        "ip": d.get("ip") or "",
        "scheme": d.get("scheme") or "https",
        "status": d.get("http_status"),
        "net_org": d.get("net_org") or "",
        "net_asn": d.get("net_asn") or "",
        "hosting": d.get("hosting") or "",
        "cdn": (d.get("cdn_name") or ("CDN" if d.get("cdn") else "")),
        "hostnames": shodan.get("hostnames") or [],
        "title": d.get("title") or "",
        "server": d.get("server") or "",
        "technologies": d.get("technologies") or [],
        "fingerprints": [f.get("product") for f in (d.get("fingerprints") or [])
                         if isinstance(f, dict) and f.get("product")],
        "login_panel": bool(d.get("login_panel")),
        "waf": d.get("cdn_name") or d.get("waf") or "",
        "favicon": str(d.get("favicon_hash") or ""),
        "jarm": str(d.get("jarm") or ""),
        "site_type": d.get("operator_type") or d.get("ai_type") or "",
        "score": d.get("score"),
        # score_breakdown is a LIST of {points, desc} — render as "+points desc".
        "score_breakdown": [{"points": b.get("points"), "desc": b.get("desc")}
                            for b in (d.get("score_breakdown") or []) if isinstance(b, dict)],
        "tls": {k: tls.get(k) for k in ("tls_protocol", "issuer_org", "issuer_cn", "not_after",
                                        "days_until_expiry", "expired", "self_signed", "cipher",
                                        "signature_algorithm", "issues") if tls.get(k) not in (None, "", [])},
        "security": {"missing": sec.get("missing") or [], "weak": sec.get("weak") or [],
                     "grade": sec.get("grade") or ""},
        "open_ports": _ports(d.get("open_ports")),
        "web_ports": _web_ports(d.get("ports"), shot_dir),
        "shodan_ports": [str(p) for p in (shodan.get("ports") or [])],
        "cpes": shodan.get("cpes") or [],
        "cves": shodan.get("vulns") or shodan.get("cves") or [],
        "cve_meta": _cve_meta(d),
        "tags": shodan.get("tags") or [],
        "paths": _paths(d.get("paths")),
        "fuzz": _paths(d.get("fuzz")),
        "nuclei": _nuclei(d.get("nuclei")),
        "findings": (int((d.get("nuclei") or {}).get("count") or 0)
                     + len(d.get("paths") or []) + len(d.get("fuzz") or [])),
        "eliminated_stage": node.eliminated_stage.value if node.eliminated_stage else "",
        "eliminated_reason": node.eliminated_reason or "",
        "shot": data_uri,       # opened in the lightbox from the picture icon by the host
    }


def build_html(funnel, engagement_id: str, *, scope: str = "all", shots_only: bool = False,
               title: str | None = None, accent: str | None = None) -> str:
    """Render the standalone, Hannibal-branded, interactive HTML page (as a string)."""
    shot_dir = SHOT_ROOT / engagement_id
    rows = [_row(n, shot_dir) for n in filter_nodes(funnel, scope, shots_only=shots_only)]
    payload = json.dumps(rows, ensure_ascii=False).replace("</", "<\\/")  # safe inside <script>
    crest = _crest_data_uri()
    crest_el = f'<div class="crest" style="--m:url({crest})"></div>' if crest else ""
    return (
        _TEMPLATE
        .replace("__ACCENT__", _safe_accent(accent))
        .replace("__CREST__", crest_el)
        .replace("__HEADING__", html.escape(title or engagement_id))
        .replace("__ENGAGEMENT__", html.escape(engagement_id))
        .replace("__SCOPE__", html.escape(scope))
        .replace("__GENERATED__", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        .replace("__COUNT__", str(len(rows)))
        .replace("__PAYLOAD__", payload)
    )


# Tokens (__NAME__) are substituted in build_html; everything else is literal, so the
# embedded CSS/JS braces need no escaping.
_TEMPLATE = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Active recon — __HEADING__</title>
<style>
  :root { color-scheme: dark; --acc:__ACCENT__;
    --bg:#0f0d0b; --panel:#1a1714; --panel2:#161310; --line:#3a332b; --txt:#ece6da;
    --mut:#9a9082; --sub:#b9b0a1; --red:#d9534f; --grn:#5aa469; --yel:#d6a24a; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--txt);
    font:13px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; }
  header { display:flex; align-items:center; gap:14px; padding:16px 22px;
    border-bottom:2px solid var(--acc); background:linear-gradient(180deg,var(--panel),var(--bg)); }
  /* crest tinted to the theme accent while keeping the engraving detail — same technique
     as the app splash: fill with the accent, multiply the grayscale crest over it (so the
     shading survives), then mask to the crest's silhouette. */
  .crest { height:56px; aspect-ratio:856/900; flex:0 0 auto;
    background-color:var(--acc); background-image:var(--m);
    background-size:contain; background-position:center; background-repeat:no-repeat;
    background-blend-mode:multiply;
    -webkit-mask:var(--m) center/contain no-repeat; mask:var(--m) center/contain no-repeat; }
  .brand { display:flex; flex-direction:column; gap:2px; }
  .wordmark { font-size:22px; font-weight:700; letter-spacing:.14em; color:var(--acc); }
  .subtitle { font-size:12px; color:var(--mut); letter-spacing:.02em; }
  .meta { margin-left:auto; text-align:right; font-size:11px; color:var(--mut);
    font-family:ui-monospace,Menlo,Consolas,monospace; line-height:1.7; }
  .meta b { color:var(--sub); font-weight:600; }
  .bar { padding:12px 22px; display:flex; align-items:center; gap:10px; }
  #q { flex:1 1 auto; max-width:440px; padding:8px 11px; background:var(--panel);
    border:1px solid var(--line); border-radius:6px; color:var(--txt); font-size:13px; }
  /* Codex — the report's key/legend, opened next to the filter box. */
  .codexbtn { flex:0 0 auto; padding:8px 14px; font-size:12px; font-weight:600; cursor:pointer;
    letter-spacing:.04em; color:var(--acc); background:color-mix(in srgb, var(--acc) 12%, transparent);
    border:1px solid color-mix(in srgb, var(--acc) 45%, var(--line)); border-radius:6px; }
  .codexbtn:hover { background:color-mix(in srgb, var(--acc) 22%, transparent); }
  #codex { position:fixed; inset:0; background:rgba(0,0,0,.82); display:none; z-index:50;
    align-items:flex-start; justify-content:center; padding:5vh 16px; overflow:auto; }
  .cxpanel { position:relative; width:100%; max-width:820px; background:var(--panel);
    border:1px solid var(--line); border-top:3px solid var(--acc); border-radius:8px;
    padding:22px 26px 26px; box-shadow:0 20px 60px rgba(0,0,0,.5); }
  .cxclose { position:absolute; top:12px; right:14px; width:26px; height:26px; cursor:pointer;
    color:var(--mut); background:transparent; border:1px solid var(--line); border-radius:5px; font-size:13px; }
  .cxclose:hover { color:var(--txt); border-color:var(--acc); }
  .cx h3 { margin:0 0 4px; font-size:16px; color:var(--acc); letter-spacing:.06em; }
  .cx .lead { margin:0 0 16px; color:var(--sub); font-size:12px; }
  .cx h4 { margin:18px 0 7px; font-size:10.5px; letter-spacing:.07em; text-transform:uppercase;
    color:var(--acc); border-bottom:1px solid var(--line); padding-bottom:4px; }
  .cx dl { margin:0; display:grid; grid-template-columns:max-content 1fr; gap:3px 14px; }
  .cx dt { color:var(--txt); font-weight:600; font-size:12px; white-space:nowrap; }
  .cx dd { margin:0; color:var(--mut); font-size:12px; line-height:1.5; }
  .cx .swrow { display:flex; flex-wrap:wrap; gap:8px 16px; margin:2px 0; }
  .cx .swrow span { display:inline-flex; align-items:center; gap:6px; color:var(--mut); font-size:12px; }
  .cx .sw { width:13px; height:13px; border-radius:3px; border:1px solid rgba(255,255,255,.15); flex:0 0 auto; }
  .cx code { font-family:ui-monospace,Menlo,Consolas,monospace; font-size:11px; color:var(--sub);
    background:rgba(255,255,255,.05); padding:1px 5px; border-radius:3px; }
  .wrap { overflow-x:auto; padding:0 12px 24px; }
  table { width:100%; border-collapse:collapse; }
  th,td { padding:8px 11px; text-align:left; border-bottom:1px solid var(--line);
    vertical-align:top; font-size:12px; }
  th { position:sticky; top:0; background:var(--panel); cursor:pointer; user-select:none;
    white-space:nowrap; color:var(--mut); font-weight:600; font-size:10.5px;
    letter-spacing:.05em; text-transform:uppercase; }
  th:hover { color:var(--txt); }
  th.sorted { color:var(--acc); }
  tbody tr:hover { background:color-mix(in srgb, var(--acc) 7%, transparent); }
  .mono { font-family:ui-monospace,Menlo,Consolas,monospace; }
  /* status cell: HTTP/HTTPS scheme chip + colour-coded code (green 2xx / yellow 3xx / red 4xx+) */
  .scheme { font-family:ui-monospace,monospace; font-size:10px; padding:1px 5px; border-radius:4px;
    color:var(--sub); background:rgba(255,255,255,.04); border:1px solid var(--line); white-space:nowrap; }
  .stcode { font-family:ui-monospace,monospace; font-weight:600; margin-left:5px; }
  /* multi-port status cell: one line per responding web port */
  .ports { display:flex; flex-direction:column; gap:3px; }
  .portline { display:inline-flex; align-items:center; gap:4px; white-space:nowrap; }
  .pnum { font-family:ui-monospace,monospace; font-size:10px; color:var(--mut); min-width:34px; }
  .host a { color:var(--txt); text-decoration:none; border-bottom:1px dotted var(--line); }
  .host a:hover { color:var(--acc); }
  .sub { color:var(--mut); font-size:11px; margin-top:2px; }
  .pill { display:inline-block; padding:0 7px; border-radius:10px; font-size:10.5px;
    border:1px solid var(--line); margin-left:5px; }
  .sel { color:var(--acc); border-color:color-mix(in srgb, var(--acc) 55%, transparent); }
  .elim { color:var(--mut); }
  .onprem { color:var(--acc); }
  .cloud { color:var(--mut); }
  .chips { margin-top:3px; }
  .chips span, .chips a { display:inline-block; margin:0 4px 3px 0; padding:1px 6px; border-radius:3px;
    background:color-mix(in srgb, var(--acc) 12%, transparent); color:var(--txt); text-decoration:none;
    border:1px solid color-mix(in srgb, var(--acc) 30%, transparent); font-size:10.5px; }
  /* Product/service fingerprint — stronger accent than a detected tech (it's an identity). */
  .fp span { background:color-mix(in srgb, var(--acc) 22%, transparent);
    border-color:var(--acc); color:var(--acc); font-weight:600; }
  .cve span, .cve a { background:rgba(217,83,79,.12); border-color:rgba(217,83,79,.35); color:var(--red); }
  .cve a:hover { background:rgba(217,83,79,.22); }
  /* CVE chips coloured by CVSS severity band. An UN-graded CVE (no CVSS yet — beyond the
     grading cap, or the enrichment step wasn't run) is neutral+dashed, NOT red, so nothing
     un-assessed masquerades as critical. Severity classes (below) override this. */
  .cve .cvechip { background:rgba(154,144,130,.08); border:1px dashed var(--line); color:var(--mut); }
  .cve .cvechip.sev-critical { background:rgba(234,95,86,.22); border:1px solid rgba(234,95,86,.6); color:#ea5f56; }
  .cve .cvechip.sev-high { background:rgba(240,144,47,.16); border:1px solid rgba(240,144,47,.48); color:#f0902f; }
  .cve .cvechip.sev-medium { background:rgba(224,194,78,.15); border:1px solid rgba(224,194,78,.42); color:#e0c24e; }
  .cve .cvechip.sev-low { background:rgba(52,195,154,.14); border:1px solid rgba(52,195,154,.4); color:#34c39a; }
  .cvechip .kev { margin-left:5px; font-size:8px; font-weight:700; letter-spacing:.05em;
    padding:0 3px; border-radius:2px; background:var(--red); color:#fff; vertical-align:1px; }
  .prio { min-width:78px; }
  .prbar { height:6px; border-radius:3px; background:var(--line); overflow:hidden; margin-top:4px; }
  .prbar > i { display:block; height:100%; background:var(--acc); }
  .prnum { font-family:ui-monospace,monospace; font-size:12px; color:var(--txt); }
  /* picture icon by the host — click to open the screenshot in the lightbox (like the app) */
  .shotbtn { display:inline-flex; align-items:center; justify-content:center; width:22px; height:20px;
    margin:0 2px 0 6px; vertical-align:-5px; padding:0; cursor:pointer; color:var(--mut);
    background:transparent; border:1px solid var(--line); border-radius:4px; }
  .shotbtn:hover { color:var(--acc); border-color:color-mix(in srgb, var(--acc) 50%, var(--line)); }
  .expander { cursor:pointer; color:var(--acc); margin-right:4px; display:inline-block; width:10px; }
  tr.detail td { background:var(--panel2); }
  .cats { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; padding:4px 2px; }
  .cat h4 { margin:0 0 5px; font-size:10.5px; letter-spacing:.06em; text-transform:uppercase;
    color:var(--acc); border-bottom:1px solid var(--line); padding-bottom:3px; }
  .cat .kv { color:var(--mut); font-size:12px; margin:2px 0; }
  .cat .kv b { color:var(--txt); font-weight:600; }
  .cat .note { color:var(--sub); font-size:11px; line-height:1.45; margin:0 0 6px; font-style:italic; }
  #lb { position:fixed; inset:0; background:rgba(0,0,0,.9); display:none;
    align-items:center; justify-content:center; padding:16px; cursor:zoom-out; }
  #lb img { max-width:97vw; max-height:94vh; border:1px solid var(--line); border-radius:4px; background:#fff; }
  footer { padding:16px 22px; border-top:1px solid var(--line); color:var(--mut); font-size:11px; }
  .empty { padding:44px; text-align:center; color:var(--mut); }
</style></head>
<body>
<header>
  __CREST__
  <div class="brand">
    <div class="wordmark">ĦΔΠΠΙΒΔŁ</div>
    <div class="subtitle">Active recon — __HEADING__</div>
  </div>
  <div class="meta">
    Engagement <b>__ENGAGEMENT__</b><br>
    scope <b>__SCOPE__</b> &middot; <b>__COUNT__</b> host(s)<br>
    generated __GENERATED__ &middot; offline
  </div>
</header>
<div class="bar">
  <input id="q" placeholder="Filter hosts, IPs, owners, titles, tech…" autocomplete="off">
  <button id="codexbtn" class="codexbtn" title="Codex — what every column, colour and badge in this report means">Codex</button>
</div>
<div class="wrap"><table id="t"><thead><tr>
  <th data-k="host">Host / IP</th>
  <th data-k="stage" title="Stage in the recon funnel — open the Codex (by the filter box) for the full pipeline">Stage</th>
  <th data-k="status">Status</th>
  <th data-k="owner">Owner</th><th data-k="title">Title / Server / Tech</th>
  <th data-k="site_type">Type</th>
  <th data-k="score" title="Priority — a 0&ndash;100 EASM score; open the Codex for how it's built">Priority</th>
  <th data-k="findings">Find</th>
</tr></thead><tbody id="b"></tbody></table></div>
<div id="lb"><img id="lbi" alt="screenshot"></div>
<div id="codex"><div class="cxpanel" role="dialog" aria-label="Codex — reading this report">
  <button class="cxclose" aria-label="Close Codex">&#10005;</button>
  <div class="cx">
    <h3>Codex</h3>
    <p class="lead">How to read this report — every column, colour and badge, and how a host earns its Priority.</p>

    <h4>Columns</h4>
    <dl>
      <dt>Host / IP</dt><dd>The hostname (links to the live site) with its resolved IP beneath. The picture icon opens the screenshot.</dd>
      <dt>Stage</dt><dd>Furthest step the host passed in the recon funnel (see the pipeline below).</dd>
      <dt>Status</dt><dd>The HTTP response: a scheme chip (<code>HTTP</code>/<code>HTTPS</code>) plus the status code, colour-coded.</dd>
      <dt>Owner</dt><dd>The network owner / org the IP belongs to, with an <b>on&#8209;prem</b> or <b>cloud</b> hosting tag.</dd>
      <dt>Title / Server / Tech</dt><dd>Page title, the <code>Server</code> banner, and detected technologies.</dd>
      <dt>Type</dt><dd>Site type — operator-set or AI-classified (Login Portal, Admin Panel, API, Dashboard, and so on).</dd>
      <dt>Priority</dt><dd>The 0&ndash;100 EASM score and its bar. Higher = more worth your attention.</dd>
      <dt>Find</dt><dd>Count of findings gathered in the loud stages (nuclei + exposed paths + content hits).</dd>
    </dl>

    <h4>Priority — how the 0&ndash;100 score is built</h4>
    <p class="lead" style="margin-bottom:8px">An explainable EASM model (Frogy/Orbis-style): points are ADDED for exposure and sensitivity signals. Expand any row for its exact point-by-point breakdown.</p>
    <dl>
      <dt>Role</dt><dd>Admin, authentication, API, database, file services, staging / dev, remote access, or exposed cloud storage.</dd>
      <dt>Login panel</dt><dd>A sign-in surface is present.</dd>
      <dt>Status codes</dt><dd>Telling responses — 403 forbidden, 5xx server errors.</dd>
      <dt>Banner</dt><dd>A version-disclosing <code>Server</code> banner.</dd>
      <dt>Unshielded</dt><dd>No WAF / CDN in front of the origin.</dd>
      <dt>TLS</dt><dd>Expired, self-signed, or obsolete (TLS 1.0 / 1.1) certificate.</dd>
      <dt>Headers</dt><dd>Missing security headers.</dd>
    </dl>

    <h4>Stage — the funnel pipeline</h4>
    <dl>
      <dt>Seed</dt><dd>Discovered by passive recon.</dd>
      <dt>Resolve</dt><dd>DNS resolves (objective — dead names are dropped).</dd>
      <dt>Liveness</dt><dd>Answers on HTTP/S (objective — non-web hosts are dropped).</dd>
      <dt>Visual</dt><dd>Screenshot + tech (parked / empty pages may be dropped).</dd>
      <dt>Fingerprint</dt><dd>TLS / headers / tech, and the Priority score is assigned.</dd>
      <dt>Select</dt><dd>The operator hand-picks who advances to the loud stages.</dd>
      <dt>Ports</dt><dd>Loud: two-phase <code>nmap</code> (runs first) — SYN/UDP discovery, then <code>-sV -O</code> + NSE on the open ports (privileged).</dd>
      <dt>Deep</dt><dd>Loud: nuclei templates / exposed paths.</dd>
    </dl>

    <h4>Colours &amp; badges</h4>
    <div class="swrow">
      <span><i class="sw" style="background:var(--grn)"></i>2xx OK</span>
      <span><i class="sw" style="background:var(--yel)"></i>3xx redirect</span>
      <span><i class="sw" style="background:var(--red)"></i>4xx / 5xx error</span>
      <span><i class="sw" style="background:var(--mut)"></i>no response</span>
    </div>
    <p class="lead" style="margin:6px 0 4px">CVE severity, by CVSS base score. CVEs are listed <b>worst-first</b>; un-graded ones sit at the end — run <b>CVE severity</b> to grade them.</p>
    <div class="swrow">
      <span><i class="sw" style="background:#ea5f56"></i>critical &#8805;9</span>
      <span><i class="sw" style="background:#f0902f"></i>high &#8805;7</span>
      <span><i class="sw" style="background:#e0c24e"></i>medium &#8805;4</span>
      <span><i class="sw" style="background:#34c39a"></i>low &lt;4</span>
      <span><i class="sw" style="background:rgba(154,144,130,.15);border-style:dashed"></i>not graded</span>
      <span><b class="kev" style="margin:0">KEV</b>on CISA's Known-Exploited list</span>
    </div>
    <dl style="margin-top:10px">
      <dt>Priority bar</dt><dd>Fills in proportion to the 0&ndash;100 score.</dd>
      <dt><span class="pill sel" style="margin:0">picked</span></dt><dd>Operator-promoted to the loud stages.</dd>
      <dt><span class="pill elim" style="margin:0">out@stage</span></dt><dd>Eliminated at that stage — hover the pill for the reason.</dd>
      <dt>Exploit label</dt><dd>A CVE's hover names its class (RCE, SQL injection, SSRF, info disclosure, …), derived from its CWE.</dd>
    </dl>

    <h4>Getting around</h4>
    <p class="lead" style="margin-bottom:0">Click a row's <b>&#9656;</b> to expand its full per-category detail (network, web / fingerprint, TLS, ports, vulnerabilities, security headers, priority breakdown). Sort by any column header, filter with the box above, and click a picture icon for the screenshot. Everything is embedded — this page needs no connection back to Hannibal.</p>
  </div>
</div></div>
<footer><span class="wordmark" style="font-size:13px">ĦΔΠΠΙΒΔŁ</span> &middot; self-contained active-recon export &middot; authorized engagement use only</footer>
<script>
const DATA = __PAYLOAD__;
const b = document.getElementById('b'), q = document.getElementById('q');
let sortK = 'score', sortDir = -1;
const NUM = new Set(['status','score','findings']);
const esc = s => String(s==null?'':s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const chips = (arr, cls) => arr && arr.length
  ? '<div class="chips '+(cls||'')+'">'+arr.map(x=>'<span>'+esc(x)+'</span>').join('')+'</div>' : '';
const CVE_RE = /^CVE-\\d{4}-\\d{3,}$/i;
const CAT_LABEL = { rce:'RCE', sqli:'SQL injection', xss:'XSS', ssrf:'SSRF',
  'auth-bypass':'Auth bypass', 'path-traversal':'Path traversal', csrf:'CSRF',
  'priv-esc':'Priv-esc', 'memory-safety':'Memory safety', dos:'DoS', 'info-disclosure':'Info disclosure' };
const sevBucket = c => c==null ? null : c>=9 ? 'critical' : c>=7 ? 'high' : c>=4 ? 'medium' : 'low';
// CVE chips link to NVD and are coloured by CVSS severity (score from keyed-Shodan or the NVD
// enrichment step); the hover shows score / exploit category / KEV. Un-scored CVEs keep the
// neutral red. Anything not CVE-shaped stays a plain chip.
function cveChips(arr, meta){
  if(!arr || !arr.length) return '';
  meta = meta || {};
  // Worst-first: highest CVSS leads, KEV breaks ties, then id — so the eye lands on the
  // most dangerous CVE. Un-scored CVEs (no CVSS yet) sort to the end.
  const ordered = arr.slice().sort((x,y)=>{
    const mx=meta[String(x).toUpperCase()]||{}, my=meta[String(y).toUpperCase()]||{};
    const cx=mx.cvss==null?-1:mx.cvss, cy=my.cvss==null?-1:my.cvss;
    if(cy!==cx) return cy-cx;
    if((my.kev?1:0)!==(mx.kev?1:0)) return (my.kev?1:0)-(mx.kev?1:0);
    return String(x).localeCompare(String(y));
  });
  const chip = x => {
    const m = meta[String(x).toUpperCase()] || {};
    const sev = m.severity || sevBucket(m.cvss);
    const cls = 'cvechip'+(sev?' sev-'+sev:'');
    const bits = [];
    if(m.cvss!=null) bits.push('CVSS '+(Math.round(m.cvss*10)/10)+(sev?' '+sev:''));
    if(m.category && CAT_LABEL[m.category]) bits.push(CAT_LABEL[m.category]);
    if(m.kev) bits.push('CISA KEV \\u2014 known exploited');
    else if(m.exploited) bits.push('known exploited');
    if(m.exploited_by && m.exploited_by.length) bits.push('listed by '+m.exploited_by.join(', '));
    if(m.epss!=null) bits.push('EPSS '+Math.round(m.epss*100)+'%');
    if(m.trending) bits.push('trending');
    const title = ' title="'+esc(x+' \\u2014 '+(bits.length?bits.join(' \\u00b7 '):'not graded yet \\u2014 run CVE severity'))+'"';
    const kev = m.kev ? '<b class="kev" title="CISA Known Exploited Vulnerability">KEV</b>' : '';
    const body = esc(x)+kev;
    return CVE_RE.test(x)
      ? '<a class="'+cls+'" href="https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(x)+'" target="_blank" rel="noopener noreferrer"'+title+'>'+body+'</a>'
      : '<span class="'+cls+'"'+title+'>'+body+'</span>';
  };
  return '<div class="chips cve">'+ordered.map(chip).join('')+'</div>';
}
const PIC = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.5" fill="currentColor" stroke="none"/><path d="M21 15l-5-5L5 21"/></svg>';
function cmp(a,c){ let x=a[sortK], y=c[sortK];
  if(NUM.has(sortK)){ x=x==null?-1:x; y=y==null?-1:y; return (x-y)*sortDir; }
  if(sortK==='owner'){ x=a.net_org||''; y=c.net_org||''; }
  if(typeof x==='boolean'){ return ((x?1:0)-(y?1:0))*sortDir; }
  return String(x).localeCompare(String(y))*sortDir; }
function url(r){ return (r.scheme||'https')+'://'+r.host; }
function stColor(s){ return s==null?'var(--mut)':s<300?'var(--grn)':s<400?'var(--yel)':'var(--red)'; }
// One scheme+code chip; `port` shown only in the multi-port case.
function portStatus(scheme, status, port){
  const sc = String(scheme||'https').toLowerCase()==='http'?'HTTP':'HTTPS';
  const pt = port?'<span class="pnum">:'+esc(port)+'</span>':'';
  return '<span class="portline">'+pt+'<span class="scheme">'+sc+'</span><span class="stcode" style="color:'+stColor(status)+'">'+esc(status==null?'\\u2014':status)+'</span></span>';
}
// Status cell: a host answering on several web ports shows ALL of them (e.g. :443 HTTPS 404 and
// :80 HTTP 200), not just the primary; a single-port host keeps the compact one-line form.
function statusCell(r){
  return (r.web_ports && r.web_ports.length>1)
    ? '<div class="ports">'+r.web_ports.map(p=>portStatus(p.scheme,p.status,p.port)).join('')+'</div>'
    : portStatus(r.scheme, r.status, null);
}
// ── per-host detail, grouped by category ──────────────────────────────────────
function kv(label, val){ return (val==null||val===''||(Array.isArray(val)&&!val.length))
  ? '' : '<div class="kv"><b>'+label+':</b> '+(Array.isArray(val)?val.map(esc).join(', '):esc(val))+'</div>'; }
function cat(title, body){ return body ? '<div class="cat"><h4>'+title+'</h4>'+body+'</div>' : ''; }
function detail(r){
  const net = kv('IP', r.ip) + kv('Owner', r.net_org) + kv('ASN', r.net_asn)
    + kv('Hosting', r.hosting) + kv('CDN', r.cdn) + kv('Hostnames', r.hostnames);
  const webPorts = (r.web_ports && r.web_ports.length>1)
    ? '<div class="kv"><b>Responding ports:</b></div>' + r.web_ports.map((p,i) =>
        kv('Port '+p.port+(p.shot?' <button class="shotbtn" data-pi="'+i+'" title="View :'+p.port+' screenshot" aria-label="View screenshot">'+PIC+'</button>':''), String(p.scheme||'https').toUpperCase()+' '+(p.status==null?'\\u2014':p.status)
           + (p.title?' \\u2014 '+p.title:'') + (p.server?' ('+p.server+')':''))).join('')
    : '';
  const web = webPorts + kv('Status', r.status) + kv('URL', url(r)) + kv('Server', r.server)
    + kv('Title', r.title) + kv('Login panel', r.login_panel?'yes':'') + kv('WAF / CDN', r.waf)
    + kv('Favicon', r.favicon) + kv('JARM', r.jarm)
    + chips((r.fingerprints||[]).map(p=>'\\u25ce '+p),'fp') + (r.technologies.length?chips(r.technologies):'');
  const tls = Object.entries(r.tls||{}).map(([k,v]) =>
    kv(k.replace(/_/g,' '), typeof v==='boolean'?(v?'yes':'no'):v)).join('');
  const ports = (r.open_ports.length?chips(r.open_ports):'')
    + (r.shodan_ports.length?'<div class="kv"><b>Shodan ports:</b></div>'+chips(r.shodan_ports):'')
    + kv('CPEs', r.cpes);
  const vuln = (r.nuclei.length?'<div class="kv"><b>Nuclei:</b></div>'+chips(r.nuclei,'cve'):'')
    + (r.cves.length?'<div class="kv"><b>Known CVEs:</b></div>'+cveChips(r.cves, r.cve_meta):'')
    + (r.paths.length?'<div class="kv"><b>Exposed paths:</b></div>'+chips(r.paths):'')
    + (r.fuzz.length?'<div class="kv"><b>Content hits:</b></div>'+chips(r.fuzz):'')
    + (r.tags.length?'<div class="kv"><b>Tags:</b></div>'+chips(r.tags):'');
  const sec = kv('Grade', r.security.grade) + kv('Missing headers', r.security.missing)
    + kv('Weak', r.security.weak);
  const prBreak = (r.score_breakdown||[]).map(x => '<div class="kv">'
    + '<b>'+(x.points>=0?'+':'')+esc(x.points)+'</b> '+esc(x.desc)+'</div>').join('');
  const prio = (r.score==null && !prBreak) ? '' :
    '<div class="note">Explainable EASM score (0\\u2013100): each signal below adds or subtracts '
    + 'points; higher means more worth your attention.</div>' + prBreak;
  const STAGE_DESC = { seed:'discovered by passive recon', resolve:'DNS resolves',
    liveness:'answers on HTTP/S', visual:'screenshotted (parked/empty may be dropped)',
    fingerprint:'TLS / headers / tech + the EASM Priority score',
    select:'hand-picked to advance to the loud stages',
    deep:'deep web checks \\u2014 nuclei / exposed paths', ports:'two-phase nmap \\u2014 discovery then -sV/-O + NSE (privileged)' };
  const stage = '<div class="note">Furthest stage this host passed in the active-recon funnel '
    + '(seed \\u2192 resolve \\u2192 liveness \\u2192 visual \\u2192 fingerprint \\u2192 select '
    + '\\u2192 ports \\u2192 deep).</div>'
    + kv('Reached', r.stage + (STAGE_DESC[r.stage]?' \\u2014 '+STAGE_DESC[r.stage]:''))
    + (r.eliminated_stage ? kv('Eliminated at', r.eliminated_stage) + kv('Reason', r.eliminated_reason)
                          : kv('Status', 'still in the running'));
  const html = cat('Funnel stage', stage) + cat('Network', net) + cat('Web / Fingerprint', web)
    + cat('TLS', tls) + cat('Ports &amp; services', ports) + cat('Vulnerabilities &amp; findings', vuln)
    + cat('Security headers', sec) + cat('Priority '+(r.score==null?'':'('+r.score+')'), prio);
  return '<div class="cats">'+(html||'<div class="kv">No further detail gathered.</div>')+'</div>';
}
function mainCells(r){
  const sel = r.selected ? '<span class="pill sel">picked</span>' : '';
  const elim = r.eliminated_stage ? '<span class="pill elim" title="'+esc(r.eliminated_reason)+'">out@'+esc(r.eliminated_stage)+'</span>' : '';
  // picture icon next to the host — click opens the embedded screenshot in the lightbox
  const pic = r.shot ? '<button class="shotbtn" title="View screenshot" aria-label="View screenshot">'+PIC+'</button>' : '';
  const hostCell = '<span class="expander">▸</span><span class="host mono"><a href="'+esc(url(r))+'" target="_blank" rel="noopener noreferrer">'+esc(r.host)+'</a></span>'+pic+sel+elim
    + (r.ip?'<div class="sub mono">'+esc(r.ip)+'</div>':'');
  const ownerCell = (r.net_org?esc(r.net_org):'—')
    + (r.hosting?'<div class="sub '+(r.hosting==='on-prem'?'onprem':'cloud')+'">'+esc(r.hosting)+'</div>':'')
    + (r.cdn?'<div class="sub cloud">CDN: '+esc(r.cdn)+'</div>':'');
  const tsCell = (r.title?esc(r.title):'<span class="sub">—</span>')
    + (r.server?'<div class="sub mono">'+esc(r.server)+'</div>':'')
    + chips((r.fingerprints||[]).map(p=>'\\u25ce '+p),'fp') + chips(r.technologies);
  const score = r.score==null ? '<span class="sub">—</span>'
    : '<div class="prnum">'+esc(r.score)+'</div><div class="prbar"><i style="width:'+Math.max(0,Math.min(100,r.score))+'%"></i></div>';
  return '<td>'+hostCell+'</td><td class="mono">'+esc(r.stage)+'</td><td>'+statusCell(r)+'</td>'
    + '<td>'+ownerCell+'</td><td>'+tsCell+'</td><td>'+(r.site_type?esc(r.site_type):'<span class="sub">—</span>')+'</td>'
    + '<td class="prio">'+score+'</td><td class="mono">'+esc(r.findings||'')+'</td>';
}
// Precompute a lightweight search string per row (NO base64 images) so filtering never
// stringifies the embedded screenshots — the old JSON.stringify(row) approach did, per key.
for(const r of DATA){ r._s = [r.host,r.ip,r.net_org,r.hosting,r.cdn,r.title,r.server,r.site_type,r.stage,
  (r.technologies||[]).join(' '),(r.fingerprints||[]).join(' '),(r.tags||[]).join(' '),(r.cves||[]).join(' '),(r.open_ports||[]).join(' ')]
  .join(' ').toLowerCase(); }
// Build each row's DOM once, then sort/filter by REORDERING or detaching the existing
// nodes — never rebuilding innerHTML — so the embedded images are decoded once, not on
// every keystroke (the real source of the lag). Detail rows are built lazily on expand.
const NODES = DATA.map((r,i) => {
  const tr = document.createElement('tr'); tr.dataset.i = i; tr.innerHTML = mainCells(r);
  const dtr = document.createElement('tr'); dtr.className = 'detail'; dtr.dataset.i = i;
  return { r, tr, dtr, built:false, expanded:false };
});
function apply(){
  document.querySelectorAll('th[data-k]').forEach(th => th.classList.toggle('sorted', th.dataset.k===sortK));
  const term = q.value.trim().toLowerCase();
  const vis = NODES.filter(x => !term || x.r._s.includes(term)).sort((a,c)=>cmp(a.r,c.r));
  if(!vis.length){ b.replaceChildren(); b.innerHTML='<tr><td colspan="8" class="empty">No hosts match.</td></tr>'; return; }
  const frag = document.createDocumentFragment();
  for(const x of vis){
    frag.appendChild(x.tr);
    if(x.expanded){
      if(!x.built){ x.dtr.innerHTML='<td colspan="8">'+detail(x.r)+'</td>'; x.built = true; }
      frag.appendChild(x.dtr);
    }
  }
  b.replaceChildren(frag);      // moves existing nodes; images are not re-decoded
}
document.querySelectorAll('th[data-k]').forEach(th => th.onclick = () => {
  const k = th.dataset.k;
  if(k===sortK) sortDir*=-1; else { sortK=k; sortDir = NUM.has(k)||k==='score'?-1:1; }
  apply();
});
let _t; q.oninput = () => { clearTimeout(_t); _t = setTimeout(apply, 120); };   // debounce
b.addEventListener('click', e => {
  const btn = e.target.closest('.shotbtn');
  if(btn){ const x = NODES[+btn.closest('tr').dataset.i];
    // a per-port icon (data-pi) opens THAT port's shot; the host icon opens the primary
    const pi = btn.dataset.pi;
    const src = (pi!=null && x.r.web_ports && x.r.web_ports[+pi]) ? x.r.web_ports[+pi].shot : x.r.shot;
    if(src){ document.getElementById('lbi').src=src; document.getElementById('lb').style.display='flex'; } return; }
  const exp = e.target.closest('.expander');
  if(exp){ const x = NODES[+exp.closest('tr').dataset.i]; x.expanded = !x.expanded; exp.textContent = x.expanded?'▾':'▸'; apply(); }
});
document.getElementById('lb').onclick = e => { e.currentTarget.style.display='none'; };
// Codex (report key/legend) — open next to the filter box; close on backdrop, the ✕, or Esc.
const codex = document.getElementById('codex');
document.getElementById('codexbtn').onclick = () => { codex.style.display='flex'; };
codex.onclick = e => { if(e.target===codex || e.target.closest('.cxclose')) codex.style.display='none'; };
document.addEventListener('keydown', e => { if(e.key==='Escape'){
  codex.style.display='none'; document.getElementById('lb').style.display='none'; } });
apply();
</script>
</body></html>
"""
