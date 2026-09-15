"""Full OSINT report builder (the interactive/full HTML report) — extracted from
osint.py. Self-contained: shared low-level utils come from report_common, the DNS map
from dns_map, dork normalisation from dorks. osint.py imports _build_report_html for its
report endpoint; exec_report imports a few report-wide helpers from here.
"""
from __future__ import annotations

import io
import ipaddress
import json
import logging
import re
import zipfile

from src.api.routes.report_common import (_esc, _safe_href, _now, fmt_ts, _BRAND,
                                           flatten_breach_creds,
                                           promoted_findings_enriched, report_head_open,
                                           REPORT_HTML_CLOSE)
from src.api.routes.dns_map import _dns_map_svg
from src.osint import screenshots as screenshot_svc
from src.osint.subdomain_cat import infer_role
from src import secrets_scan

log = logging.getLogger(__name__)

# Sentinel where the redaction banner is spliced in after the final secrets sweep. An HTML
# comment so it is inert if (defensively) it ever survives, and distinctive enough that the
# patterns sweep can never touch it.
_REDACT_BANNER_MARK = "<!--HANNIBAL_REDACT_BANNER-->"


def _identify_hash(raw: str) -> str:
    """Best-effort hash-type identification from a hash string's shape."""
    h = (raw or "").strip()
    if not h:
        return ""
    if re.match(r"^\$2[aby]\$", h):
        return "bcrypt"
    if re.match(r"^\$1\$", h):
        return "md5crypt"
    if re.match(r"^\$5\$", h):
        return "sha256crypt"
    if re.match(r"^\$6\$", h):
        return "sha512crypt"
    if re.match(r"^\$argon2", h, re.I):
        return "argon2"
    if re.match(r"^\{SSHA\}", h, re.I):
        return "SSHA (LDAP)"
    if re.match(r"^[0-9a-f]{32}:[0-9a-f]{32}$", h, re.I):
        return "NTLM (LM:NT)"
    if re.match(r"^\*[0-9A-F]{40}$", h, re.I):
        return "MySQL4.1+"
    if re.match(r"^[0-9a-f]{32}$", h, re.I):
        return "MD5 / NTLM (32 hex)"
    if re.match(r"^[0-9a-f]{40}$", h, re.I):
        return "SHA-1"
    if re.match(r"^[0-9a-f]{56}$", h, re.I):
        return "SHA-224"
    if re.match(r"^[0-9a-f]{64}$", h, re.I):
        return "SHA-256"
    if re.match(r"^[0-9a-f]{96}$", h, re.I):
        return "SHA-384"
    if re.match(r"^[0-9a-f]{128}$", h, re.I):
        return "SHA-512"
    if re.match(r"^[0-9a-f]{16}$", h, re.I):
        return "MySQL323 / LM (16 hex)"
    return "unknown"


_DEFAULT_THEME = {
    "bg": "#0a0a0a", "panel": "#111111", "surface": "#1a1a1a", "border": "#2a2a2a",
    "purple": "#c08a3e", "purple_bright": "#e0b063", "text": "#f0f0f0", "muted": "#888888",
    "green": "#22c55e", "red": "#ef4444", "orange": "#ff9f0a", "yellow": "#eab308", "blue": "#3b82f6",
    # Finding-severity scale ("Colorblind-Safe", dark values — matches the app --sev-* tokens).
    # Listed here so the sanitizer's key allowlist admits forwarded sev values, and so the dark
    # default fallback suits the dark default background.
    "sev_critical": "#ea5f56", "sev_high": "#f0902f", "sev_medium": "#e0c24e",
    "sev_low": "#34c39a", "sev_info": "#56a8e6",
}

# Theme values arrive from URL query params (attacker-controllable) and are spliced
# straight into the stylesheet, so they must be strictly color-shaped. Allowlist ONLY:
# hex colors, plain keywords (e.g. transparent), numbers+units, and the safe color
# functions rgb/rgba/hsl/hsla whose interior is limited to digits, commas, dots, %,
# slashes and whitespace. Everything else is rejected — notably url(...), @import,
# expression(...), javascript:, backslashes, or any other function — so a crafted
# value can't inject an active/beaconing CSS token (privacy/SSRF) into the report.
_SAFE_THEME_VALUE = re.compile(
    r"^(?:"
    r"#[0-9a-fA-F]{3,8}"                            # hex color
    r"|[a-zA-Z][a-zA-Z-]{0,30}"                     # keyword (transparent, currentColor, …)
    r"|-?\d+(?:\.\d+)?(?:%|px|em|rem|deg|vh|vw)?"    # number + optional unit
    r"|(?:rgb|rgba|hsl|hsla)\([0-9.,%/\s]{1,40}\)"  # safe color function
    r")$"
)


def _report_root_css(theme: dict | None) -> str:
    """Build the :root color block, overriding defaults with the caller-supplied
    live theme (sanitized) so the report matches the system color at generation time."""
    t = dict(_DEFAULT_THEME)
    if theme:
        for k, v in theme.items():
            # Only accept known keys and strictly color-shaped values (prevents CSS
            # injection — see _SAFE_THEME_VALUE; rejects url()/@import/expression()/…).
            if k in t and isinstance(v, str) and _SAFE_THEME_VALUE.match(v.strip()):
                t[k] = v.strip()
    return (
        ":root{"
        f"--bg:{t['bg']};--panel:{t['panel']};--surface:{t['surface']};--border:{t['border']};"
        f"--purple:{t['purple']};--purple-bright:{t['purple_bright']};--text:{t['text']};--muted:{t['muted']};"
        # --purple-dim: a dimmed accent, derived from the theme (the bronze block used
        # to hard-set it). Defined here so the full report works without that block.
        f"--purple-dim:color-mix(in srgb,{t['purple']} 72%,{t['muted']});"
        f"--green:{t['green']};--red:{t['red']};--orange:{t['orange']};--yellow:{t['yellow']};--blue:{t['blue']};"
        f"--sev-critical:{t['sev_critical']};--sev-high:{t['sev_high']};--sev-medium:{t['sev_medium']};--sev-low:{t['sev_low']};--sev-info:{t['sev_info']};"
        "--mono:'IBM Plex Mono','Fira Code','Cascadia Code',Consolas,monospace;"
        "--sans:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;}"
    )


_REPORT_RULES = """
*{box-sizing:border-box}
html{scrollbar-width:thin;scrollbar-color:var(--border) var(--bg)}
body::-webkit-scrollbar{width:11px;height:11px}
body::-webkit-scrollbar-track{background:var(--bg)}
body::-webkit-scrollbar-thumb{background:var(--border);border-radius:6px;border:2px solid var(--bg)}
body::-webkit-scrollbar-thumb:hover{background:var(--muted)}
body{background:var(--bg);color:var(--text);font-family:var(--sans);margin:0;padding:40px 32px;line-height:1.6}
.wrap{max-width:960px;margin:0 auto}
h1{font-family:var(--mono);font-size:24px;color:var(--purple-bright);margin:0 0 4px;letter-spacing:.02em}
h2{font-family:var(--mono);font-size:15px;color:var(--purple-bright);margin:32px 0 12px;
   border-bottom:1px solid var(--border);padding-bottom:6px;letter-spacing:.05em;text-transform:uppercase}
h3{font-family:var(--mono);font-size:13px;color:var(--text);margin:18px 0 8px}
.meta{font-family:var(--mono);font-size:11px;color:var(--muted)}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}
.card{background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:14px 18px;min-width:150px}
.card .n{font-family:var(--mono);font-size:22px;color:var(--purple-bright)}
.card .l{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.block{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:14px 16px;margin:10px 0}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:11px;margin-top:8px}
th{text-align:left;color:var(--muted);text-transform:uppercase;font-size:10px;letter-spacing:.04em;
   padding:5px 8px;border-bottom:1px solid var(--border)}
td{padding:5px 8px;border-bottom:1px solid var(--border);color:var(--text);overflow-wrap:break-word;word-break:normal;vertical-align:top}
tr:last-child td{border-bottom:none}
.pw{color:var(--red)}
.hash{color:var(--yellow)}
.htype{color:var(--muted)}
.chip{display:inline-block;font-family:var(--mono);font-size:10px;padding:2px 8px;border-radius:3px;
   background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.4);color:var(--red);margin:0 6px 4px 0}
.cve-refs{margin-top:8px;display:flex;flex-wrap:wrap;gap:0}
.cve-ref{display:inline-block;font-family:var(--mono);font-size:10px;padding:2px 8px;border-radius:3px;
   background:rgba(59,130,246,.10);border:1px solid rgba(59,130,246,.35);color:var(--blue);
   margin:0 6px 4px 0;text-decoration:none}
.cve-ref:hover{background:rgba(59,130,246,.20)}
.dim{color:var(--muted);font-size:11px;font-family:var(--mono)}
.empty{color:var(--muted);font-family:var(--mono);font-size:12px;font-style:italic}
.leaked{font-size:11px;color:var(--text);margin-top:4px}
.foot{margin-top:40px;font-family:var(--mono);font-size:10px;color:var(--muted);
   border-top:1px solid var(--border);padding-top:12px}
.brand{font-family:var(--mono);font-size:13px;color:var(--purple-bright);letter-spacing:.18em;
   margin-bottom:14px;opacity:.9}
.toolbar{position:fixed;top:16px;right:20px;display:flex;gap:8px}
.toolbar button,.toolbar .dl{font-family:var(--mono);font-size:11px;cursor:pointer;padding:6px 12px;border-radius:5px;
   background:var(--surface);border:1px solid var(--purple);color:var(--purple-bright);text-decoration:none;display:inline-block}
.toolbar button:hover,.toolbar .dl:hover{background:var(--purple);color:#fff}
.tools{position:sticky;top:0;z-index:5;background:var(--bg);padding:10px 0 12px;border-bottom:1px solid var(--border);margin:14px 0 8px}
.searchbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
#q{flex:1;min-width:220px;font-family:var(--mono);font-size:12px;padding:8px 10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;color:var(--text)}
#q:focus{outline:none;border-color:var(--purple)}
.tbtn{font-family:var(--mono);font-size:10px;cursor:pointer;padding:6px 10px;border-radius:5px;background:var(--surface);border:1px solid var(--border);color:var(--muted)}
.tbtn:hover{color:var(--text);border-color:var(--purple)}
.fchips{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.fchip{font-family:var(--mono);font-size:10px;cursor:pointer;padding:3px 9px;border-radius:999px;background:var(--surface);border:1px solid var(--purple);color:var(--purple-bright);user-select:none}
.fchip.off{opacity:.45;border-color:var(--border);color:var(--muted)}
details.sec{border:1px solid var(--border);border-radius:6px;margin:8px 0;background:var(--panel)}
details.sec>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:8px;padding:10px 14px;font-family:var(--mono);font-size:13px;color:var(--purple-bright);letter-spacing:.04em;text-transform:uppercase}
details.sec>summary::-webkit-details-marker{display:none}
details.sec>summary::before{content:'\\25B8';color:var(--muted);font-size:10px}
details.sec[open]>summary::before{content:'\\25BE'}
.sec-c{margin-left:auto;font-size:10px;color:var(--muted);background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:1px 8px}
.sec-body{padding:2px 14px 14px}
.sdgrid{display:flex;flex-wrap:wrap;gap:5px}
.sd{font-family:var(--mono);font-size:11px;background:var(--surface);border:1px solid var(--border);border-radius:3px;padding:2px 7px;color:var(--text)}
.sd small{color:var(--muted);margin-left:6px}
.atk{margin-top:3px;font-size:9px;color:var(--muted)}
.atkid{display:inline-block;font-family:var(--mono);font-size:9px;padding:0 4px;margin:0 3px 2px 0;
   border:1px solid var(--blue);border-radius:3px;color:var(--blue);text-decoration:none}
.atkid:hover{background:var(--blue);color:#fff}
"""


# ── Uniform report chrome — shared by ALL report types (OSINT, engagement, parser) ──
# A fixed light "bronze" palette (Hannibal's default accent, themes.ts bronze-normal)
# that overrides the app's runtime theme so every report renders as the same clean
# white/bronze document on screen AND in PDF. Declared AFTER _report_root_css so it
# wins; fonts still come from that block. Append to every report's CSS.
_REPORT_THEME_CSS = """
:root{
  --bg:#ffffff;--panel:#ffffff;--surface:#faf6ef;--border:#e6ddcd;
  --purple:#c08a3e;--purple-bright:#a9742f;--purple-dim:#8a5e22;--text:#1c1813;--muted:#7a6f5d;
  --green:#15803d;--red:#c0352f;--orange:#c2410c;--yellow:#b45309;--blue:#2563eb;
  --sev-critical:#cc1b28;--sev-high:#b45000;--sev-medium:#8a7000;--sev-low:#00795a;--sev-info:#0063a6;
}
"""

# Suppress the browser's auto print header/footer (URL/blob link, date, page numbers):
# margin:0 leaves no @page margin box for them, and page whitespace is restored via
# body padding. print-color-adjust forces the light surfaces + accents to print.
_REPORT_PRINT_CSS = """
html,body{-webkit-print-color-adjust:exact !important;print-color-adjust:exact !important;color-adjust:exact !important}
@page{margin:0}
@media print{
  body{padding:14mm}
  .toolbar,.tools,#q,.tbtn,.fchips{display:none !important}
  details.sec>.sec-body{display:block !important}
  tr,.rsn,.card{break-inside:avoid;page-break-inside:avoid}
  h2,summary{break-after:avoid}
}
"""

# ── Report v2 navigation chrome (only appended when REPORT_V2) ────────────────
# Clickable summary tiles, a severity roll-up strip, and a fixed sticky table-of-
# contents rail with scroll-spy. The rail sits in the left gutter on wide screens
# and collapses to a "☰ Contents" overlay on narrow ones; hidden entirely in print.
_REPORT_V2_CSS = """
a.card{text-decoration:none;transition:border-color .12s,transform .12s}
a.card:hover{border-color:var(--purple);transform:translateY(-1px)}
.sevstrip{display:flex;gap:20px;flex-wrap:wrap;margin:10px 0 6px;align-items:baseline;
  padding:8px 0;border-top:1px solid var(--border);border-bottom:1px solid var(--border)}
.sevtile{display:inline-flex;gap:6px;align-items:baseline;text-decoration:none}
.sevtile .n{font-family:var(--mono);font-size:15px;font-weight:600}
.sevtile .l{font-size:10px;color:var(--muted);letter-spacing:.04em;text-transform:uppercase}
.sevtile.z{opacity:.35}
.sevtile.crit .n{color:var(--sev-critical)}.sevtile.high .n{color:var(--sev-high)}
.sevtile.med .n{color:var(--sev-medium)}
.sevtile.low .n{color:var(--sev-low)}
.sevtile.kev .n{color:var(--red)}
.sevtile.clean .n{color:var(--green)}
.toc{position:fixed;top:70px;left:16px;width:214px;max-height:calc(100vh - 92px);overflow-y:auto;
  background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:10px 8px;z-index:6;
  scrollbar-width:thin;scrollbar-color:var(--border) transparent}
.toc::-webkit-scrollbar{width:8px}
.toc::-webkit-scrollbar-track{background:transparent}
.toc::-webkit-scrollbar-thumb{background:var(--border);border-radius:4px}
.toc::-webkit-scrollbar-thumb:hover{background:var(--muted)}
.toc h4{margin:2px 6px 8px;font-family:var(--mono);font-size:10px;letter-spacing:.08em;
  text-transform:uppercase;color:var(--muted)}
.toc a{display:flex;align-items:center;gap:7px;padding:4px 8px;border-radius:5px;font-family:var(--mono);
  font-size:11px;color:var(--muted);text-decoration:none;border-left:2px solid transparent}
.toc a:hover{color:var(--text);background:var(--surface)}
.toc a.active{color:var(--purple-bright);border-left-color:var(--purple);background:var(--surface)}
.toc a .tc{margin-left:auto;font-size:9px;color:var(--muted)}
.toc a .dot{width:6px;height:6px;border-radius:50%;flex:none;background:var(--border)}
.toc a .dot.crit{background:var(--sev-critical)}.toc a .dot.high{background:var(--sev-high)}
.toc a .dot.med{background:var(--sev-medium)}
.toc a .dot.low{background:var(--sev-low)}
.toc-toggle{display:none}
@media (max-width:1439px){
  .toc{display:none;top:56px;box-shadow:0 8px 30px rgba(0,0,0,.28)}
  body.toc-open .toc{display:block}
  .toc-toggle{display:inline-block}
}
@media print{.toc,.toc-toggle{display:none !important}}
/* Slim sticky bar: one tight row, chip wall hidden until "Filter" is toggled. */
.tools{padding:8px 0 !important;margin:10px 0 6px !important}
.tools .searchbar{gap:6px}
#q{padding:6px 10px}
#fchips{display:none;margin-top:8px}
body.chips-open #fchips{display:flex}
#filterToggle.on{color:var(--purple-bright);border-color:var(--purple)}
a.tbtn{text-decoration:none;display:inline-flex;align-items:center}
#dlBtn{color:var(--purple-bright);border-color:var(--purple)}
#dlBtn:hover{background:var(--purple);color:#fff}
#dlBtn.busy{opacity:.8;pointer-events:none;animation:dlpulse 1.1s ease-in-out infinite}
@keyframes dlpulse{50%{opacity:.4}}
"""

# ── Folded-findings chrome (only appended when REPORT_DEDUPE) ─────────────────
# Each Nuclei template becomes one collapsible group; the affected hosts sit in a
# nested <details>. The print rule force-reveals every host list so the PDF is
# never missing data even though the groups render collapsed on screen.
_REPORT_DEDUPE_CSS = """
.ndgroup{background:var(--surface);border:1px solid var(--border);border-radius:6px;margin:6px 0}
.ndgroup>details>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:10px;
  padding:8px 12px;font-family:var(--mono);font-size:12px}
.ndgroup>details>summary::-webkit-details-marker{display:none}
.ndgroup>details>summary::before{content:'\\25B8';color:var(--muted);font-size:9px}
.ndgroup>details[open]>summary::before{content:'\\25BE'}
.ndsev{font-weight:600;text-transform:uppercase;font-size:10px;min-width:62px}
.ndname{color:var(--text);flex:1;word-break:break-word}
.ndcount{margin-left:auto;font-size:10px;color:var(--muted);background:var(--panel);
  border:1px solid var(--border);border-radius:999px;padding:1px 9px;white-space:nowrap}
.ndhosts{padding:2px 12px 12px 34px}
.ndhost{font-family:var(--mono);font-size:11px;color:var(--text);word-break:break-all;padding:1px 0}
@media print{.ndhosts{display:block !important}}
"""


def _dehashed_table_html(rows: list[dict], redact: bool = True) -> str:
    if not rows:
        return '<div class="empty">No Dehashed entries.</div>'
    headers = ["email", "username", "password", "hash", "type", "phone", "database"]
    out = ["<table><thead><tr>"]
    out += [f"<th>{h}</th>" for h in headers]
    out.append("</tr></thead><tbody>")
    for row in rows:
        if not isinstance(row, dict):
            continue
        hsh = str(row.get("hashed_password") or row.get("hash") or "")
        pw = str(row.get("password") or "")
        db = str(row.get("database_name") or row.get("database") or "")
        # Mask the RAW value, THEN escape — the mask is safe ascii+ellipsis; masking after
        # _esc would mis-measure the length shown. _identify_hash still keys off the raw hsh.
        pw_cell = secrets_scan.mask_value(pw) if (redact and pw) else pw
        hsh_cell = secrets_scan.mask_value(hsh) if (redact and hsh) else hsh
        out.append("<tr class='srow'>")
        out.append(f"<td>{_esc(row.get('email'))}</td>")
        out.append(f"<td>{_esc(row.get('username'))}</td>")
        out.append(f'<td class="pw">{_esc(pw_cell) or "—"}</td>')
        out.append(f'<td class="hash">{_esc(hsh_cell) or "—"}</td>')
        out.append(f'<td class="htype">{_esc(_identify_hash(hsh)) if hsh else "—"}</td>')
        out.append(f"<td>{_esc(row.get('phone')) or '—'}</td>")
        out.append(f"<td>{_esc(db)}</td>")
        out.append("</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _hibp_html(breaches: list) -> str:
    if not breaches:
        return '<div class="empty">No HIBP breaches.</div>'
    out = []
    for b in breaches:
        if isinstance(b, str):
            out.append(f'<div class="block srow"><span class="chip">{_esc(b)}</span></div>')
            continue
        if not isinstance(b, dict):
            continue
        name = b.get("Name") or b.get("Title") or "breach"
        date = b.get("BreachDate") or b.get("AddedDate") or ""
        classes = b.get("DataClasses") or []
        desc = re.sub(r"<[^>]+>", "", str(b.get("Description") or ""))[:300]
        parts = [f'<div class="block srow"><span class="chip">{_esc(name)}</span>']
        if date:
            parts.append(f'<span class="dim">{_esc(date)}</span>')
        if classes:
            parts.append(f'<div class="leaked"><span class="dim">Leaked:</span> {_esc(", ".join(map(str, classes)))}</div>')
        if desc:
            parts.append(f'<div class="dim" style="margin-top:4px">{_esc(desc)}</div>')
        parts.append("</div>")
        out.append("".join(parts))
    return "".join(out)


def _aggregate_findings(runs: list[dict]) -> dict:
    """Parse the per-run findings_json events into structured, dedup'd collections
    so the report can render every check's data as searchable sections — with IPs
    associated to subdomains where the source provided them."""
    subs: dict[str, dict] = {}          # host -> {"ips": set, "sources": set}
    wildcards: set[str] = set()
    cohosted: set[str] = set()          # reverse-IP co-tenants (NOT real subdomains)
    ports: list[dict] = []
    web: list[dict] = []
    paths: list[dict] = []
    emails: set[str] = set()
    social: set[str] = set()
    generators: set[str] = set()
    dns: dict[str, dict] = {}           # target -> records
    dns_graph: dict = {}                # dnsdumpster-style resolved graph
    whois: dict[str, dict] = {}         # target -> parsed
    asn: list[dict] = []
    wb_urls: set[str] = set()
    wb_sensitive: list[dict] = []
    mail: list[dict] = []
    lookalikes: list[dict] = []          # dnstwist registered permutations
    uninstalled: set[str] = set()        # checks whose CLI tool reported installed=False
    zone: dict = {}                      # zone-transfer (AXFR) result
    nuclei: list[dict] = []              # nuclei vuln/misconfig findings
    cves: list[dict] = []                # CVE-correlation findings (product → known CVEs)
    shodan: list[dict] = []
    censys: list[dict] = []
    abuseipdb: list[dict] = []
    s3scanner: list[dict] = []           # open cloud-storage buckets (S3Scanner)
    cloud_enum: list[dict] = []          # multi-cloud asset exposure (cloud-enum)
    darkweb: list[dict] = []
    phone: list[dict] = []
    people: list[dict] = []              # named people (SEC EDGAR / ARIN)
    email_format: str = ""               # inferred org email naming convention
    tech_stack: set[str] = set()         # AI-Recon discovered technologies
    ai_recon_creds: list[dict] = []      # AI-Recon leaked credential references
    ai_recon_infra: list[dict] = []      # AI-Recon infrastructure findings
    manual_hosts: set[str] = set()       # operator-injected hosts (manual add-targets)
    manual_ips: set[str] = set()         # operator-injected IPs
    rdap: dict = {}                      # domain registration (RDAP)
    related_domains: list[str] = []      # reverse-WHOIS shared-registrant domains
    breach_creds: list[dict] = []        # breach lookups of discovered emails (opt-in)
    github_secrets: list[dict] = []      # trufflehog-verified secrets from public GitHub repos
    github_endpoints: set[str] = set()   # endpoints mentioning the domain (GitHub code search)
    msft: dict = {}                      # Microsoft 365 / Entra tenant map

    def add_sub(host, ip=None, source=None):
        host = str(host or "").strip().lower().rstrip(".")
        if not host or host.startswith("*."):
            return
        e = subs.setdefault(host, {"ips": set(), "sources": set()})
        if ip:
            # Store only genuine IPs. Some sources (e.g. the Pentest-Tools export)
            # put a status string like "Did not resolve." in the IP column; that's
            # not an address, so it must never land in the set — a host left with no
            # valid IP then falls out of the report's resolved-subdomains filter.
            ip_s = str(ip).strip()
            try:
                ipaddress.ip_address(ip_s)
                e["ips"].add(ip_s)
            except ValueError:
                pass
        if source:
            e["sources"].add(source)

    for r in runs:
        target = r.get("target", "")
        try:
            events = json.loads(r.get("findings_json") or "[]")
        except (ValueError, TypeError):
            events = []
        for f in events:
            if not isinstance(f, dict):
                continue
            check = f.get("check", "")
            data = f.get("data", {})
            if not isinstance(data, dict):
                continue
            if data.get("installed") is False:
                uninstalled.add(check)
            if check == "breach_creds" and isinstance(data.get("results"), list):
                breach_creds.append(data)
            if check == "cert_transparency":
                for s in (data.get("subdomains") or data.get("unique_names") or []):
                    add_sub(s, source="CT")
                for w in (data.get("wildcards") or []):
                    if w:
                        wildcards.add(str(w))
            elif check == "subdomains":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "hostsearch")
                    else:
                        add_sub(s, source="hostsearch")
            elif check == "pentest_tools_subs":
                # Imported from a Pentest-Tools.com scan — treated as passive subdomains.
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "Pentest-Tools")
                    else:
                        add_sub(s, source="Pentest-Tools")
            elif check == "gowitness_subs":
                # Hosts an uploaded gowitness capture looked at (url + redirect final_url) —
                # in-scope ones not already known, folded in as confirmed live subdomains.
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "gowitness")
                    else:
                        add_sub(s, source="gowitness")
            elif check == "dns":
                recs = data.get("records") or {}
                if recs:
                    dns[target] = recs
                    for ip in recs.get("A", []):
                        add_sub(target, ip, "dns")
            elif check == "whois":
                p = data.get("parsed") or {}
                if p:
                    whois[target] = p
            elif check == "asn":
                if data.get("raw"):
                    asn.append({"ip": data.get("ip", ""), "raw": str(data.get("raw", ""))[:300]})
            elif check == "dns_graph":
                if data.get("nodes"):
                    dns_graph = data
            elif check == "reverse_ip":
                # Co-located on the same IP — kept separate from real subdomains.
                for hh in (data.get("hosts") or []):
                    if hh:
                        cohosted.add(str(hh).strip().lower())
            elif check == "port_scan":
                for p in (data.get("open_ports") or []):
                    if isinstance(p, dict):
                        ports.append({"target": target, "port": p.get("port", ""), "banner": p.get("banner", "")})
            elif check == "http_probe":
                best = data.get("best") or {}
                if isinstance(best, dict) and best.get("status"):
                    web.append({"url": best.get("url", ""), "status": best.get("status", ""),
                                "title": best.get("title", ""),
                                "tech": ", ".join(best.get("technologies", []) or [])})
            elif check == "common_paths":
                for p in (data.get("found") or []):
                    if isinstance(p, dict):
                        paths.append({"target": target, "path": p.get("path", ""), "status": p.get("status", "")})
            elif check == "theharvester":
                for h in (data.get("hosts") or []):
                    if isinstance(h, dict):
                        add_sub(h.get("host", ""), h.get("ip"), "theHarvester")
                for e in (data.get("emails") or []):
                    if e:
                        emails.add(str(e))
            elif check == "subfinder":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "subfinder")
                    else:
                        add_sub(s, source="subfinder")
            elif check == "amass":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "amass")
                    else:
                        add_sub(s, source="amass")
            elif check == "sublist3r":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "sublist3r")
                    else:
                        add_sub(s, source="sublist3r")
            elif check == "dnsrecon":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "dnsrecon")
                    else:
                        add_sub(s, source="dnsrecon")
            elif check == "ai_recon":
                for s in (data.get("subdomains") or []):
                    if isinstance(s, dict):
                        add_sub(s.get("host", ""), s.get("ip"), "AI-Recon")
                    else:
                        add_sub(s, source="AI-Recon")
                for e in (data.get("emails") or []):
                    if e:
                        emails.add(str(e))
                for p in (data.get("people") or []):
                    if isinstance(p, dict) and p.get("name"):
                        people.append({**p, "source": p.get("source", "AI-Recon")})
                for t in (data.get("tech_stack") or []):
                    if t:
                        tech_stack.add(str(t))
                for c in (data.get("credentials") or []):
                    if isinstance(c, dict) and c.get("detail"):
                        ai_recon_creds.append(c)
                for i in (data.get("infrastructure") or []):
                    if isinstance(i, dict) and i.get("detail"):
                        ai_recon_infra.append(i)
            elif check == "people":
                if data.get("email_format"):
                    email_format = str(data.get("email_format"))
                for p in (data.get("people") or []):
                    if isinstance(p, dict) and p.get("name"):
                        people.append(p)
                        for e in (p.get("emails") or []):
                            if e:
                                emails.add(str(e))
            elif check == "rdap":
                if data.get("found"):
                    rdap = data
                    for e in (data.get("emails") or []):
                        if e:
                            emails.add(str(e))
            elif check == "reverse_whois":
                for d in (data.get("domains") or []):
                    if d:
                        related_domains.append(str(d))
            elif check == "content_harvest":
                for e in (data.get("emails") or []):
                    emails.add(str(e))
                for s in (data.get("social") or []):
                    social.add(str(s))
                if data.get("generator"):
                    generators.add(str(data.get("generator")))
            elif check == "wayback":
                for u in (data.get("urls") or []):
                    if isinstance(u, dict) and u.get("url"):
                        wb_urls.add(u["url"])
                for u in (data.get("sensitive") or []):
                    if isinstance(u, dict):
                        wb_sensitive.append(u)
            elif check == "mail_auth":
                mail.append(data)
            elif check == "dnstwist":
                for r in (data.get("registered") or []):
                    if isinstance(r, dict) and r.get("domain"):
                        lookalikes.append(r)
            elif check == "zone_transfer":
                if data.get("nameservers"):
                    zone = data
            elif check == "nuclei":
                for f in (data.get("findings") or []):
                    if isinstance(f, dict) and f.get("name"):
                        nuclei.append(f)
            elif check == "cve_correlate":
                for p in (data.get("products") or []):
                    if isinstance(p, dict) and p.get("cves"):
                        cves.append(p)
            elif check == "github":
                if data.get("configured"):
                    for s in (data.get("subdomains") or []):
                        add_sub(s, source="GitHub")
                    for e in (data.get("endpoints") or []):
                        if e:
                            github_endpoints.add(str(e))
                    for sec in (data.get("secrets") or []):
                        if isinstance(sec, dict):
                            github_secrets.append(sec)
            elif check == "msft":
                if data.get("uses_m365"):
                    msft = data
            elif check == "otx_urls":
                for u in (data.get("urls") or []):    # fold OTX historical URLs into the URL set
                    if u:
                        wb_urls.add(str(u))
            elif check == "tls":
                # SAN entries on the target's cert are free, confirmed subdomains.
                for h in (data.get("san_hosts") or []):
                    if h and not str(h).startswith("*."):
                        add_sub(h, source="TLS SAN")
            elif check == "shodan" and data.get("configured") is not False:
                shodan.append(data)
            elif check == "censys" and data.get("configured") and not data.get("error"):
                # Skip 'no data'/error shells (they rendered as an empty "— AS  country:
                # services:" box). Keep only entries with real observed data.
                if data.get("asn") or data.get("services"):
                    censys.append(data)
            elif check == "abuseipdb" and data.get("configured") is not False:
                abuseipdb.append(data)
            elif check == "s3scanner" and data.get("installed") is not False:
                if data.get("buckets"):
                    s3scanner.append(data)
            elif check == "cloud_enum" and data.get("installed") is not False:
                if data.get("findings"):
                    cloud_enum.append(data)
            elif check == "darkweb":
                for it in (data.get("results") or []):
                    if isinstance(it, dict):
                        darkweb.append(it)
            elif check == "phone" and data.get("valid") is not None:
                phone.append(data)
            elif check == "manual_import":
                for hh in (data.get("hosts") or []):
                    h = str(hh).strip().lower()
                    if h:
                        manual_hosts.add(h)
                        add_sub(h, source="Manual add")     # surfaces in Subdomains if it later resolves
                for ii in (data.get("ips") or []):
                    ip_s = str(ii).strip()
                    if ip_s:
                        manual_ips.add(ip_s)

    return {
        "subs": subs, "wildcards": sorted(wildcards), "cohosted": sorted(cohosted),
        "ports": ports, "web": web, "paths": paths,
        "emails": sorted(emails), "social": sorted(social), "generators": sorted(generators),
        "dns": dns, "dns_graph": dns_graph, "whois": whois, "asn": asn,
        "wayback": {"urls": sorted(wb_urls), "sensitive": wb_sensitive},
        "mail": _dedupe_mail(mail), "lookalikes": lookalikes, "zone": zone,
        "nuclei": nuclei, "cves": cves,
        "shodan": _dedupe_by_ip(shodan), "censys": _dedupe_by_ip(censys),
        "abuseipdb": _dedupe_by_ip(abuseipdb), "s3scanner": s3scanner,
        "cloud_enum": cloud_enum,
        "darkweb": darkweb, "phone": phone,
        "people": _dedupe_people(people), "email_format": email_format,
        "rdap": rdap, "related_domains": sorted(set(related_domains)),
        "breach_creds": breach_creds, "uninstalled": sorted(uninstalled),
        "tech_stack": sorted(tech_stack),
        "ai_recon_creds": _dedupe_rows(ai_recon_creds, ("type", "detail", "url")),
        "ai_recon_infra": _dedupe_rows(ai_recon_infra, ("type", "detail", "url")),
        "github_secrets": github_secrets, "github_endpoints": sorted(github_endpoints),
        "msft": msft,
        "manual_targets": {"hosts": sorted(manual_hosts), "ips": sorted(manual_ips)},
    }


def _dedupe_people(people: list[dict]) -> list[dict]:
    """Collapse repeated person rows across runs by (name, source). Also drops role-account
    placeholders (e.g. '(role account)') so the People list stays real named individuals —
    cleans up historical scans stored before that filter moved to collection time."""
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for p in people:
        name = (p.get("name") or "").strip()
        key = (name.lower(), p.get("source", ""))
        if not key[0] or name.startswith("(") or key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def _dedupe_mail(mail: list[dict]) -> list[dict]:
    """One mail-auth posture per domain. Re-scanning the same target stores an
    identical mail_auth record per run, so N historical scans render N copies."""
    by_domain: dict[str, dict] = {}
    for m in mail:
        key = str(m.get("domain") or "").strip().lower() or json.dumps(m, sort_keys=True, default=str)
        by_domain[key] = m                     # last (most recent run) wins
    return list(by_domain.values())


def _dedupe_by_ip(items: list[dict]) -> list[dict]:
    """One record per IP for host-view checks (Shodan / Censys / AbuseIPDB), which
    otherwise repeat once per scan of the same target."""
    by_ip: dict[str, dict] = {}
    for d in items:
        key = str(d.get("ip") or "").strip() or json.dumps(d, sort_keys=True, default=str)
        by_ip[key] = d
    return list(by_ip.values())


def _dedupe_rows(items: list[dict], keys: tuple[str, ...]) -> list[dict]:
    """Drop exact-duplicate rows (same values across `keys`) — AI-Recon aggregates
    credential/infra hits across every query and run, producing repeat rows."""
    seen: set[tuple] = set()
    out: list[dict] = []
    for d in items:
        sig = tuple(str(d.get(k, "")).strip() for k in keys)
        if sig in seen:
            continue
        seen.add(sig)
        out.append(d)
    return out


def _ai_recon_table(items: list[dict], redact: bool = True) -> str:
    """Render AI-Recon credential/infra rows as proper table HTML, dropping the URL
    column when every row's URL is blank (the LLM often omits it, leaving a wall of
    empty cells). NB: _table wants pre-rendered <tr> rows, not a list of lists —
    passing a list here previously rendered the raw Python repr into the report.

    When ``redact``, the free-text ``detail`` line is run through the data-layer secrets
    sweep first — the LLM sometimes echoes a leaked key/token verbatim into it."""
    has_url = any((d.get("url") or "").strip() for d in items)
    cols = ["type", "detail"] + (["url"] if has_url else [])

    def _detail(d: dict) -> str:
        v = str(d.get("detail", ""))
        return secrets_scan.redact_free_text(v) if redact else v

    rows = "".join(
        "<tr class='srow'>"
        f"<td>{_esc(d.get('type', ''))}</td>"
        f"<td style='word-break:break-word'>{_esc(_detail(d))}</td>"
        + (f"<td style='word-break:break-all'>{_esc(d.get('url', ''))}</td>" if has_url else "")
        + "</tr>"
        for d in items
    )
    return _table(cols, rows)


# Role tiers for the People breakdown — matched against the job title (keyword contains).
_ROLE_TIERS = [
    ("Executive", ("chief", "ceo", "cfo", "cto", "ciso", "cio", "coo", "cmo", "president",
                   "founder", "owner", "partner", "principal")),
    ("VP / Director", ("vice president", " vp", "vp ", "svp", "evp", "director", "head of")),
    ("Management", ("manager", " lead", "lead ", "supervisor", "chief of staff")),
    ("Technical / IT", ("engineer", "developer", "architect", "admin", "devops", "sysadmin",
                        "security", "analyst", "scientist", "network", "infrastructure")),
]


def _role_tier(title: str) -> str:
    t = (title or "").strip().lower()
    if not t:
        return "Unknown"
    for tier, kws in _ROLE_TIERS:
        if any(k in t for k in kws):
            return tier
    return "Other"


def _count_by(people: list[dict], key) -> dict[str, int]:
    counts: dict[str, int] = {}
    for p in people:
        k = (key(p) or "unknown").strip() or "unknown"
        counts[k] = counts.get(k, 0) + 1
    return counts


def _people_bars(counts: dict[str, int], total: int, color: str) -> str:
    """Horizontal CSS bars (no JS, print-friendly) for a label→count breakdown."""
    if not counts:
        return "<div class='empty'>—</div>"
    out = []
    for label, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        pct = int(round(n / total * 100)) if total else 0
        out.append(
            "<div style='display:flex;align-items:center;gap:8px;margin:3px 0'>"
            f"<div style='width:130px;font-size:11px;color:var(--text)'>{_esc(label)}</div>"
            "<div style='flex:1;background:var(--surface);border-radius:3px;height:14px'>"
            f"<div style='width:{pct}%;background:{color};height:14px;border-radius:3px;min-width:2px'></div></div>"
            f"<div style='width:34px;text-align:right;font-size:11px;color:var(--muted)'>{n}</div></div>")
    return "".join(out)


def _people_breakdown_html(people: list[dict]) -> str:
    """Role + source breakdown bars shown above the People table."""
    total = len(people)
    by_role = _count_by(people, lambda p: _role_tier(p.get("title", "")))
    by_source = _count_by(people, lambda p: p.get("source", ""))
    return (
        "<div style='display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:12px'>"
        f"<div><div class='dim' style='margin-bottom:4px'>By role</div>"
        f"{_people_bars(by_role, total, 'var(--purple)')}</div>"
        f"<div><div class='dim' style='margin-bottom:4px'>By source</div>"
        f"{_people_bars(by_source, total, 'var(--blue)')}</div></div>")


def _not_installed_notice(tool: str, purpose: str, install: str = "") -> str:
    """A visible 'tool not installed' notice for a report section, so an empty section
    reads as a missing tool rather than missing data."""
    inst = f" Install it with <code>{_esc(install)}</code>." if install else ""
    return (f"<div class='empty'>⚠ <b>{_esc(tool)}</b> is not installed, so this check "
            f"produced no data.{inst}<br><span class='dim'>{_esc(purpose)}</span></div>")


# ── Report v2 navigation layer (additive, revertible) ────────────────────────
# Flip to False to render the classic report (no clickable summary tiles, no
# severity roll-up, no sticky table-of-contents rail). Everything the flag gates
# is purely additive chrome — the 35 data sections render identically either way,
# so turning this off is a complete, safe revert with no data-path changes.
REPORT_V2 = True

# Fold repeated findings so the report shrinks instead of just scrolling further.
# When on, a Nuclei template that fired on N hosts renders as ONE collapsible group
# ("<template> — N hosts") instead of N near-identical rows. This changes what the
# section *shows*, so it is a separate, independently-revertible flag from REPORT_V2:
# no data is dropped (every host stays in the DOM, searchable, and force-expanded in
# print), only folded behind a disclosure. Flip to False for the classic flat table.
REPORT_DEDUPE = True

# Omit sections that have no content (count 0) — including "tool not installed" notices —
# so the report shows only sections with real data. Flip to False for the full, always-
# every-section layout.
REPORT_HIDE_EMPTY = True


def _sec_id(title: str) -> str:
    """Stable #anchor id for a section title, so summary tiles and the TOC rail
    can deep-link to it (native <details> auto-opens on fragment navigation)."""
    return "sec-" + re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")


# Catalogue of every section the Technical (full) report can emit, grouped for the UI's
# section picker. The id is _sec_id(label) — the SAME id the emit-loop derives from each
# section's title, so a picked-subset filter (see `include` in _build_report_html) matches
# reliably. Labels here MUST match the sections.append(...) titles verbatim. A section that
# isn't listed here is treated as fail-open (always kept) so a newly-added section never
# silently disappears when the user selects a subset. Groups are display-only.
_REPORT_SECTION_GROUPS: list[tuple[str, list[str]]] = [
    ("Summary & Findings", [
        "Methodology", "Findings", "Manual Findings",
        "High-Value Findings (Claude Code verified)", "Breach Results", "Commands", "Raw Findings"]),
    ("Attack Surface", [
        "Active Recon", "Attack Surface Leaderboard", "Initial Access Targets", "Subdomains",
        "Manually Added Targets", "Co-hosted (reverse-IP)", "Open Ports", "Web Services",
        "Screenshots", "Common Paths"]),
    ("Vulnerabilities", [
        "Vulnerability Findings (Nuclei)", "CVE Correlation", "Surus / Offensive Scan"]),
    ("DNS & Domain", [
        "DNS Records", "DNS Map", "WHOIS", "ASN / Netblocks", "Domain Registration (RDAP)",
        "Related Domains (Reverse-WHOIS)", "Mail Auth (SPF/DMARC/DKIM)", "Zone Transfer (AXFR)",
        "Lookalike Domains"]),
    ("People & Credentials", [
        "People / Org Contacts", "Emails", "Breached Credentials", "Social / Contact Links", "Phone"]),
    ("Tech & Recon", [
        "Generators / Tech", "Tech Stack (AI-Recon)", "Credential References (AI-Recon)",
        "Infrastructure (AI-Recon)", "Historical URLs (Wayback + OTX)", "Exposed Secrets (GitHub)",
        "Cloud Tenant (Microsoft 365)"]),
    ("External Intel", [
        "Shodan", "Censys", "AbuseIPDB Reputation", "Open Cloud Storage (S3Scanner)",
        "Cloud Asset Exposure (cloud-enum)", "Dark-Web Mentions"]),
    ("Dork Findings", [
        "Manually-Logged Dork Findings", "Google Dork Findings"]),
]


def report_section_catalogue() -> list[dict]:
    """The section picker's catalogue: [{group, sections:[{id,label}]}] for the frontend."""
    return [{"group": grp,
             "sections": [{"id": _sec_id(lbl), "label": lbl} for lbl in labels]}
            for grp, labels in _REPORT_SECTION_GROUPS]


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _nuclei_grouped_body(nuclei: list[dict], sev_color: dict, summary: str) -> tuple[str, int]:
    """Fold Nuclei findings that share a template (name + severity) into one
    collapsible group listing every affected host, instead of one flat row per hit.

    Returns (body_html, group_count). No finding is dropped: every host stays in the
    DOM inside the group (so section-search still matches on it) and print force-opens
    the groups. Groups are ordered by severity, then by how many hosts they hit."""
    groups: dict[tuple, list[dict]] = {}
    for f in nuclei:
        key = (f.get("name", ""), (f.get("severity") or "info").lower())
        groups.setdefault(key, []).append(f)
    ordered = sorted(groups.items(),
                     key=lambda kv: (_SEV_RANK.get(kv[0][1], 5), -len(kv[1]), kv[0][0].lower()))
    note = (f"<div class='dim' style='margin-bottom:8px'>{len(ordered)} unique findings "
            f"across {len(nuclei)} occurrences · {summary}</div>")
    parts = [note]
    for (name, sev), items in ordered:
        color = sev_color.get(sev, "var(--muted)")
        # Preserve every host; dedupe only exact-duplicate URLs within one template.
        hosts, seen = [], set()
        for it in items:
            u = it.get("matched_at", "") or ""
            if u not in seen:
                seen.add(u); hosts.append(u)
        tags = sorted({t for it in items for t in (it.get("tags") or [])})
        host_html = "".join(f"<div class='ndhost'>{_esc(hh)}</div>" for hh in hosts)
        tag_html = (f"<div class='dim' style='margin-top:6px'>tags: {_esc(', '.join(tags))}</div>"
                    if tags else "")
        n = len(items)
        parts.append(
            "<div class='srow ndgroup'><details>"
            f"<summary><span class='ndsev' style='color:{color}'>{_esc(sev.upper())}</span>"
            f"<span class='ndname'>{_esc(name)}</span>"
            f"<span class='ndcount'>{n} host{'s' if n != 1 else ''}</span></summary>"
            f"<div class='ndhosts'>{host_html}{tag_html}</div>"
            "</details></div>")
    return "".join(parts), len(ordered)


def _cve_severity(cvss, severity: str | None) -> str:
    """Bucket a CVE into a severity band — source-provided name first, else the CVSS score.
    Delegates to the shared normalizer so every surface bands identically."""
    from src.severity import normalize
    return normalize(severity, cvss)


# Curated CVE research pivots (adapted from leebaird/discover misc/cve.sh, which opens the
# same authoritative sources as browser tabs). Rendered as per-CVE link-chips so the operator
# pivots from a correlated CVE to each source in one click — the useful half of that script,
# fitted to our automated report instead of a manual tab-opener.
_CVE_REF_SITES: list[tuple[str, str]] = [
    ("NVD", "https://nvd.nist.gov/vuln/detail/{cve}"),
    ("KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}"),
    ("EPSS", "https://www.first.org/epss/?cve={cve}"),
    ("Exploit-DB", "https://www.exploit-db.com/search?q={cve}"),
    ("GitHub", "https://github.com/advisories?query={cve}"),
]
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _cve_id_link(cid: str) -> str:
    """A CVE id as an NVD link (well-formed ids only), else the escaped id. For the flat
    CVE table where a full chip row would be too wide."""
    norm = (cid or "").strip().upper()
    if not _CVE_ID_RE.match(norm):
        return _esc(cid or "")
    return (f"<a href='https://nvd.nist.gov/vuln/detail/{norm}' target='_blank' "
            f"rel='noopener noreferrer' class='cve-ref'>{norm}</a>")


def _cve_ref_links(cid: str) -> str:
    """A row of outbound research link-chips (NVD/KEV/EPSS/Exploit-DB/GitHub advisories) for a
    CVE id. Empty for a malformed id — the strict regex both gates rendering and guarantees the
    id is URL/HTML-safe, so it's substituted into hrefs directly."""
    cid = (cid or "").strip().upper()
    if not _CVE_ID_RE.match(cid):
        return ""
    chips = "".join(
        f"<a href='{url.format(cve=cid)}' target='_blank' rel='noopener noreferrer' "
        f"class='cve-ref'>{label}</a>"
        for label, url in _CVE_REF_SITES)
    return f"<div class='cve-refs'>{chips}</div>"


def _cve_grouped_body(cves: list[dict], sev_color: dict) -> tuple[str, int]:
    """Fold CVE-correlation findings that share a CVE id into one collapsible group
    listing every affected product/version, instead of one flat row per (product, CVE)
    pair. A product fingerprinted on N hosts is looked up once per host, so a given CVE
    otherwise repeats N times in the table — this collapses that to one honest entry.

    Returns (body_html, unique_cve_count). No finding is dropped: every affected product
    stays in the DOM (so section-search still matches it) and print force-opens the
    groups. Groups are ordered by severity, then by how many products they affect."""
    groups: dict[str, dict] = {}
    occurrences = 0
    for p in cves:
        prod = " ".join(f"{p.get('product', '')} {p.get('version', '')}".split())
        for c in (p.get("cves") or []):
            cid = c.get("cve_id") or ""
            if not cid:
                continue
            occurrences += 1
            g = groups.setdefault(cid, {"cvss": None, "kev": False, "severity": None,
                                        "epss": None, "trending": False, "exploited": False,
                                        "summary": "", "products": [], "seen": set()})
            if g["cvss"] is None and c.get("cvss") is not None:
                g["cvss"] = c.get("cvss")
            if g["epss"] is None and c.get("epss") is not None:
                g["epss"] = c.get("epss")
            g["kev"] = g["kev"] or bool(c.get("kev"))
            g["trending"] = g["trending"] or bool(c.get("trending"))
            g["exploited"] = g["exploited"] or bool(c.get("exploited"))
            if not g["severity"] and c.get("severity"):
                g["severity"] = c.get("severity")
            if not g["summary"] and c.get("summary"):
                g["summary"] = c.get("summary")
            if prod and prod not in g["seen"]:
                g["seen"].add(prod)
                g["products"].append(prod)

    for _cid, g in groups.items():
        g["sev"] = _cve_severity(g["cvss"], g["severity"])
        # Fill EPSS from the offline mirror when the finding didn't carry it (the chat
        # grounding pass enriches the mirror; a single local SQLite read, no network).
        if g["epss"] is None:
            try:
                from src.osint import cve_db
                g["epss"] = (cve_db.grade(_cid) or {}).get("epss")
            except Exception:
                pass
    ordered = sorted(groups.items(),
                     key=lambda kv: (_SEV_RANK.get(kv[1]["sev"], 5),
                                     -len(kv[1]["products"]), kv[0]))

    sev_counts: dict[str, int] = {}
    for _cid, g in groups.items():
        sev_counts[g["sev"]] = sev_counts.get(g["sev"], 0) + 1
    breakdown = " · ".join(f"{sev_counts[s]} {s}" for s in _SEV_RANK if sev_counts.get(s))
    kev_total = sum(1 for _cid, g in groups.items() if g["kev"])
    epss_high = sum(1 for _cid, g in groups.items() if (g.get("epss") or 0) >= 0.5)
    roll = f"{len(ordered)} unique CVEs across {occurrences} occurrences"
    if breakdown:
        roll += f" · {breakdown}"
    if kev_total:
        roll += f" · {kev_total} KEV"
    if epss_high:
        roll += f" · {epss_high} EPSS≥50%"
    parts = [f"<div class='dim' style='margin-bottom:8px'>{roll}</div>"]

    for cid, g in ordered:
        sev = g["sev"]
        color = sev_color.get(sev, "var(--muted)")
        meta = []
        if g["cvss"] is not None:
            meta.append(f"CVSS {g['cvss']}")
        if g.get("epss") is not None:
            meta.append(f"EPSS {round(float(g['epss']) * 100)}%")
        if g["kev"]:
            meta.append("KEV")
        meta_html = (f"<span class='dim' style='margin-left:8px;font-size:11px'>"
                     f"{_esc(' · '.join(meta))}</span>" if meta else "")
        prod_html = "".join(f"<div class='ndhost'>{_esc(pp)}</div>" for pp in g["products"])
        summ_html = (f"<div class='dim' style='margin-top:6px'>{_esc(g['summary'][:200])}</div>"
                     if g["summary"] else "")
        n = len(g["products"])
        parts.append(
            "<div class='srow ndgroup'><details>"
            f"<summary><span class='ndsev' style='color:{color}'>{_esc(sev.upper())}</span>"
            f"<span class='ndname'>{_esc(cid)}{meta_html}</span>"
            f"<span class='ndcount'>{n} product{'s' if n != 1 else ''}</span></summary>"
            f"<div class='ndhosts'>{prod_html}{summ_html}{_cve_ref_links(cid)}</div>"
            "</details></div>")
    return "".join(parts), len(ordered)


def _web_grouped_body(web: list[dict]) -> tuple[str, int]:
    """Fold web services that share an identical fingerprint (status + title + tech)
    into one collapsible group listing every URL, instead of one flat row per host.
    Load balancers, wildcard hosting and parked pages make many hosts show the exact
    same status+title+tech — this collapses that near-duplicate wall to one entry.

    Returns (body_html, unique_fingerprint_count). No service is dropped: every URL
    stays in the DOM (so section-search still matches it) and print force-opens the
    groups. Groups are ordered by how many hosts share the fingerprint (biggest first)."""
    groups: dict[tuple, list[dict]] = {}
    for w in web:
        key = (str(w.get("status", "")), str(w.get("title", "")), str(w.get("tech", "")))
        groups.setdefault(key, []).append(w)
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    note = (f"<div class='dim' style='margin-bottom:8px'>{len(ordered)} unique fingerprints "
            f"across {len(web)} services</div>")
    parts = [note]
    for (status, title, tech), items in ordered:
        urls, seen = [], set()
        for it in items:
            u = it.get("url", "") or ""
            if u not in seen:
                seen.add(u); urls.append(u)
        url_html = "".join(f"<div class='ndhost'>{_esc(u)}</div>" for u in urls)
        bits = [b for b in (status, title, tech) if b]
        label = _esc(" · ".join(bits)) if bits else "(no fingerprint)"
        n = len(items)
        parts.append(
            "<div class='srow ndgroup'><details>"
            f"<summary><span class='ndname'>{label}</span>"
            f"<span class='ndcount'>{n} host{'s' if n != 1 else ''}</span></summary>"
            f"<div class='ndhosts'>{url_html}</div>"
            "</details></div>")
    return "".join(parts), len(ordered)


def _sec(title: str, count: int, body: str, open_: bool = True) -> str:
    """A collapsible report section (native <details> dropdown) with a live count.
    Carries a stable id so it is deep-linkable; the id is inert in classic mode."""
    op = " open" if open_ else ""
    return (
        f"<details class='sec'{op} id='{_sec_id(title)}' data-sec='{_esc(title)}'>"
        f"<summary><span>{_esc(title)}</span><span class='sec-c'>{count}</span></summary>"
        f"<div class='sec-body'>{body}</div></details>"
    )


def _table(headers: list[str], rows: str) -> str:
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>"


def _chip_grid(items) -> str:
    return "<div class='sdgrid'>" + "".join(f"<span class='srow sd'>{_esc(x)}</span>" for x in items) + "</div>"


def _md_lite(text: str) -> str:
    """Minimal, safe Markdown→HTML for methodology prose (headings, lists, paragraphs).

    Every line is escaped first, so no raw HTML from the model can render in the report."""
    import re as _re
    out: list[str] = []
    in_ul = in_ol = False

    def _fmt(s: str) -> str:
        """Escape, then render inline **bold** so emphasis markers never show as literal
        asterisks in the report."""
        return _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", _esc(s.strip()))

    def _close():
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>"); in_ul = False
        if in_ol:
            out.append("</ol>"); in_ol = False

    for ln in (text or "").replace("\r\n", "\n").split("\n"):
        s = ln.rstrip()
        if not s.strip():
            _close(); continue
        h = _re.match(r"^(#{1,6})\s+(.*)$", s)
        if h:
            _close()
            level = min(len(h.group(1)) + 2, 6)   # '#' → <h3> so it nests under the section's <h2>
            out.append(f"<h{level}>{_fmt(h.group(2))}</h{level}>"); continue
        ul = _re.match(r"^\s*[-*]\s+(.*)$", s)
        if ul:
            if not in_ul:
                _close(); out.append("<ul>"); in_ul = True
            out.append(f"<li>{_fmt(ul.group(1))}</li>"); continue
        ol = _re.match(r"^\s*\d+[.)]\s+(.*)$", s)
        if ol:
            if not in_ol:
                _close(); out.append("<ol>"); in_ol = True
            out.append(f"<li>{_fmt(ol.group(1))}</li>"); continue
        _close()
        out.append(f"<p>{_fmt(s)}</p>")
    _close()
    return "\n".join(out)


def _scan_cmd_str(target: str, check: str, data: dict) -> str:
    """A representative shell command for an automated scan check (for the report's
    audit-log-style Commands list). Returns '' for checks we don't surface."""
    t = target
    if check == "reverse_ip":
        return f"curl -s 'https://api.hackertarget.com/reverseiplookup/?q={data.get('ip') or '<resolved-ip>'}'"
    if check == "theharvester":
        srcs = data.get("sources") or "<configured sources>"
        return f"theHarvester -d {t} -b {srcs}"
    if check == "subfinder":
        return f"subfinder -d {t} -all -silent"
    if check == "amass":
        return f"amass enum -passive -d {t}"
    if check == "sublist3r":
        return f"sublist3r -d {t} -n"
    if check == "dnsrecon":
        return f"dnsrecon -d {t} -t std -j /dev/stdout"
    if check == "ai_recon":
        return f"# AI-Recon: LLM-generated search queries via {data.get('search_engine', 'web')}"
    if check == "people":
        return (f"# SEC EDGAR company_tickers.json + Form 4 filings; "
                f"ARIN whois.arin.net/rest/ip/<ip> POCs for {t}")
    if check == "rdap":
        return f"curl -s -H 'Accept: application/rdap+json' https://rdap.org/domain/{t}"
    if check == "reverse_whois":
        return f"# WhoisXML Reverse WHOIS API — registrant '{data.get('term') or '<registrant>'}'"
    if check == "shodan":
        return f"shodan host {data.get('ip') or '<resolved-ip>'}"
    if check == "censys":
        return f"censys view {data.get('ip') or '<resolved-ip>'}"
    if check == "abuseipdb":
        return f"abuseipdb check {data.get('ip') or '<resolved-ip>'}"
    return {
        "whois": f"whois {t}",
        "dns": f"dig {t} A AAAA CNAME MX NS SOA TXT CAA SRV",
        "subdomains": f"curl -s 'https://api.hackertarget.com/hostsearch/?q={t}'",
        "cert_transparency": f"curl -s 'https://crt.sh/?q={t}&output=json'   # + Certspotter",
        "asn": f"curl -s 'https://api.hackertarget.com/aslookup/?q={t}'",
        "wayback": f"curl -s 'http://web.archive.org/cdx/search/cdx?url={t}/*&output=json'",
        "mail_auth": f"dig TXT {t}; dig TXT _dmarc.{t}; dig TXT <selector>._domainkey.{t}",
        "dnstwist": f"dnstwist -r {t}",
        "s3scanner": f"s3scanner -bucket-file <candidates-from-{t}> -json -threads 8",
        "cloud_enum": f"cloud_enum -k <keyword-from-{t}> -m <mutations> -f json -l <log>   # AWS/Azure/GCP",
        "zone_transfer": f"for ns in $(dig +short NS {t}); do dig AXFR {t} @$ns; done",
        "phone": f"# numverify validate {t}",
        "darkweb": f"# ahmia.fi search '{t}'",
        "http_probe": f"httpx -u {t} -title -tech-detect -status-code",
        "nuclei": f"nuclei -u https://{t} -u http://{t} -severity medium,high,critical -jsonl",
        "common_paths": f"# probe common paths on {t} (robots.txt, .git/, .env, …)",
        "port_scan": f"# TCP connect scan {t} (top ports)",
        "content_harvest": f"curl -s https://{t}/   # harvest emails / social / generator",
    }.get(check, "")


def _scan_cmd_result(check: str, data: dict, status: str) -> tuple[str, bool]:
    """A one-line result + ok flag for an automated scan check."""
    if status in ("error", "failed") or data.get("error"):
        return (str(data.get("error") or "check failed"), False)
    if check == "whois":
        p = data.get("parsed") or {}
        return (f"registrar: {p.get('registrar', '?')}" if p else "whois retrieved", True)
    if check == "dns":
        recs = data.get("records") or {}
        n = sum(len(v) for v in recs.values())
        return (f"{n} records across {len(recs)} types ({', '.join(recs.keys())})", True)
    if check == "subdomains":
        return (f"{len(data.get('subdomains') or [])} subdomains", True)
    if check == "cert_transparency":
        return (f"{data.get('total', len(data.get('subdomains') or []))} names from CT "
                f"({', '.join(f'{k}:{v}' for k, v in (data.get('sources') or {}).items())})", True)
    if check == "asn":
        return ((str(data.get("raw", "")).splitlines() or ["ok"])[0][:120], True)
    if check == "wayback":
        return (f"{data.get('total', 0)} archived URLs, {len(data.get('sensitive') or [])} sensitive", True)
    if check == "mail_auth":
        return (f"SPF {'yes' if data.get('spf') else 'no'}, "
                f"DMARC {data.get('dmarc_policy') or 'none'}, DKIM {len(data.get('dkim') or [])}", True)
    if check == "reverse_ip":
        return (f"{len(data.get('hosts') or [])} co-hosted domains", True)
    if check == "nuclei":
        if data.get("installed") is False:
            return ("nuclei not installed", False)
        if data.get("error"):
            return (str(data["error"]), False)
        sc = data.get("severity_counts", {})
        return (f"{data.get('count', 0)} findings ({', '.join(f'{n} {s}' for s, n in sc.items()) or 'none'})", True)
    if check == "dnstwist":
        if data.get("installed") is False:
            return ("dnstwist not installed", False)
        return (f"{data.get('count', 0)} registered lookalikes, {data.get('with_mx', 0)} mail-capable", True)
    if check == "s3scanner":
        if data.get("installed") is False:
            return ("s3scanner not installed", False)
        if data.get("error"):
            return (str(data["error"]), False)
        return (f"{data.get('open_count', 0)} open / {len(data.get('buckets') or [])} existing buckets "
                f"({data.get('candidates_scanned', 0)} candidates)", True)
    if check == "cloud_enum":
        if data.get("installed") is False:
            return ("cloud-enum not installed", False)
        if data.get("error"):
            return (str(data["error"]), False)
        finds = data.get("findings") or []
        return (f"{data.get('open_count', 0)} public / {len(finds)} cloud assets discovered "
                f"(AWS/Azure/GCP)", True)
    if check == "zone_transfer":
        if data.get("vulnerable"):
            return ("VULNERABLE — zone transfer (AXFR) allowed", False)
        return (f"refused by all {len(data.get('nameservers') or [])} nameservers", True)
    if check == "theharvester":
        if data.get("installed") is False:
            return ("theHarvester not installed", False)
        return (f"{data.get('total_hosts', len(data.get('hosts') or []))} hosts, "
                f"{len(data.get('emails') or [])} emails", True)
    if check == "subfinder":
        if data.get("installed") is False:
            return ("subfinder not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "amass":
        if data.get("installed") is False:
            return ("amass not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "sublist3r":
        if data.get("installed") is False:
            return ("sublist3r not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "dnsrecon":
        if data.get("installed") is False:
            return ("dnsrecon not installed", False)
        return (f"{data.get('count', len(data.get('subdomains') or []))} subdomains", True)
    if check == "ai_recon":
        if data.get("error"):
            return (f"AI-Recon: {data['error']}", False)
        parts = []
        if data.get("subdomains"):
            parts.append(f"{len(data['subdomains'])} subs")
        if data.get("emails"):
            parts.append(f"{len(data['emails'])} emails")
        if data.get("people"):
            parts.append(f"{len(data['people'])} people")
        if data.get("credentials"):
            parts.append(f"{len(data['credentials'])} cred refs")
        if data.get("infrastructure"):
            parts.append(f"{len(data['infrastructure'])} infra")
        return (f"AI-Recon: {', '.join(parts) or 'no findings'} ({data.get('queries_run', 0)} queries)", bool(parts))
    if check == "people":
        srcs = data.get("sources") or {}
        return (f"{data.get('count', 0)} people (SEC: {srcs.get('sec', '?')}, "
                f"ARIN: {srcs.get('arin', '?')})", True)
    if check == "rdap":
        if data.get("found") is False:
            return (str(data.get("note") or "no RDAP record"), True)
        reg = data.get("registrant") or {}
        who = reg.get("email") or reg.get("org") or reg.get("name") or "redacted"
        return (f"registrar: {data.get('registrar', '?')}, registrant: {who}, "
                f"{len(data.get('emails') or [])} emails", True)
    if check == "reverse_whois":
        if data.get("error"):
            return (str(data["error"]), False)
        return (f"{data.get('count', len(data.get('domains') or []))} domains share the registrant", True)
    if check == "shodan":
        return (f"{len(data.get('ports') or [])} ports, {len(data.get('vulns') or [])} CVEs", True)
    if check == "censys":
        return (f"AS{data.get('asn', '')} {data.get('as_name', '')}, {len(data.get('services') or [])} services", True)
    if check == "abuseipdb":
        if data.get("error"):
            return (str(data["error"]), False)
        return (f"abuse confidence {data.get('abuse_score', 0)}%, {data.get('total_reports', 0)} reports", True)
    if check == "phone":
        return ("valid" if data.get("valid") else "invalid / not found", True)
    if check == "darkweb":
        return (f"{len(data.get('results') or [])} mentions", True)
    if check == "http_probe":
        best = data.get("best") or {}
        return (f"{best.get('url', '')} → {best.get('status', '')}" if best else "no response", True)
    if check == "common_paths":
        return (f"{len(data.get('found') or [])} paths found", True)
    if check == "port_scan":
        return (f"{len(data.get('open_ports') or [])} open ports", True)
    if check == "content_harvest":
        if data.get("challenged"):
            return ("behind anti-bot challenge (Cloudflare/DataDome) — use browser (gowitness) path", False)
        return (f"{len(data.get('emails') or [])} emails, {len(data.get('social') or [])} social links", True)
    return ("completed", True)


def _scan_commands(runs: list[dict]) -> list[dict]:
    """Turn each automated scan check into an audit-log-style command entry."""
    out: list[dict] = []
    for r in runs:
        target = r.get("target", "")
        ts = r.get("finished_at") or r.get("started_at") or ""
        try:
            events = json.loads(r.get("findings_json") or "[]")
        except (ValueError, TypeError):
            events = []
        for f in events:
            if not isinstance(f, dict):
                continue
            check = f.get("check", "")
            data = f.get("data", {}) if isinstance(f.get("data"), dict) else {}
            if check in ("shodan", "censys", "abuseipdb") and data.get("configured") is False:
                continue
            cmd = _scan_cmd_str(target, check, data)
            if not cmd:
                continue
            result, ok = _scan_cmd_result(check, data, str(f.get("status", "")).lower())
            out.append({"command": cmd, "output": result, "exit_code": 0 if ok else 1,
                        "timestamp": ts, "auto": True, "source": f.get("source", "")})
    return out


def _cmd_row(c: dict, tz: str = "UTC", hour: str = "24", redact: bool = False) -> str:
    """Render one command entry (operator-run or automated scan) for the report.

    When ``redact``, the command's stdout is run through the data-layer secrets sweep
    (patterns + entropy) before escaping — tool output routinely echoes tokens/keys."""
    exit_code = c.get("exit_code")
    badge_color = "var(--green)" if exit_code == 0 else "var(--red)"
    tag = ""
    if c.get("auto"):
        src = c.get("source") or ""
        tag = ("<span style='font-family:var(--mono);font-size:9px;padding:1px 5px;border-radius:3px;flex-shrink:0;"
               "background:rgba(var(--purple-rgb),0.14);color:var(--purple-bright);"
               f"border:1px solid rgba(var(--purple-rgb),0.3)'>AUTO{(' · ' + _esc(src)) if src else ''}</span>")
    output = str(c.get("output") or "")
    if redact and output:
        output = secrets_scan.redact_free_text(output)
    pre = ""
    if output.strip():
        clipped = output[:4000] + ("\n… (truncated)" if len(output) > 4000 else "")
        pre = ("<pre style='white-space:pre-wrap;word-break:break-all;margin:6px 0 0;background:var(--bg);"
               "border:1px solid var(--border);border-radius:4px;padding:8px 10px;font-family:var(--mono);"
               f"font-size:10px;color:var(--text)'>{_esc(clipped)}</pre>")
    return (
        "<div class='block srow'>"
        "<div style='display:flex;gap:8px;align-items:center;flex-wrap:wrap'>"
        f"{tag}"
        f"<code style=\"font-family:var(--mono);font-size:12px;color:var(--text);word-break:break-all;flex:1\">$ {_esc(c.get('command', ''))}</code>"
        f"<span style='font-family:var(--mono);font-size:10px;color:{badge_color}'>exit {_esc(exit_code if exit_code is not None else '?')}</span></div>"
        f"<div class='dim' style='margin-top:3px'>{_esc(fmt_ts(c.get('timestamp', ''), tz, hour) if c.get('timestamp') else '')}</div>{pre}</div>"
    )


_REPORT_SCRIPT = """<script>
(function(){
  var q=document.getElementById('q');
  function refresh(){
    var term=(q&&q.value||'').trim().toLowerCase();
    document.querySelectorAll('details.sec').forEach(function(sec){
      if(sec.dataset.off==='1'){sec.style.display='none';return;}
      var rows=sec.querySelectorAll('.srow'),shown=0;
      rows.forEach(function(r){
        var ok=!term||r.textContent.toLowerCase().indexOf(term)!==-1;
        r.style.display=ok?'':'none';if(ok)shown++;
      });
      sec.style.display=(term&&rows.length&&!shown)?'none':'';
      var c=sec.querySelector('.sec-c');if(c&&rows.length)c.textContent=shown;
      if(term&&shown)sec.open=true;
    });
  }
  if(q)q.addEventListener('input',refresh);
  document.querySelectorAll('.fchip').forEach(function(ch){
    ch.addEventListener('click',function(){
      ch.classList.toggle('off');
      var sec=document.querySelector('details.sec[data-sec="'+ch.dataset.sec+'"]');
      if(sec)sec.dataset.off=ch.classList.contains('off')?'1':'';
      refresh();
    });
  });
  var ex=document.getElementById('expand'),co=document.getElementById('collapse');
  if(ex)ex.onclick=function(){document.querySelectorAll('details.sec').forEach(function(s){if(s.dataset.off!=='1')s.open=true;});};
  if(co)co.onclick=function(){document.querySelectorAll('details.sec').forEach(function(s){s.open=false;});};

  // Click-to-sort: each report table's column headers sort that column (numeric-
  // aware, toggling asc/desc). Plays nice with the search filter — row display
  // state is preserved across reordering.
  function cellText(row,i){var c=row.children[i];return c?(c.textContent||'').trim():'';}
  function asNum(s){var n=parseFloat(s.replace(/[, ]/g,''));return (/^[0-9., ]+%?$/.test(s)&&!isNaN(n))?n:null;}
  // Severity/tier columns must sort by rank (critical>high>medium>low>info), never A-Z.
  var SEV={critical:0,crit:0,high:1,medium:2,med:2,moderate:2,low:3,info:4,informational:4,none:5,clean:5};
  function sevRank(s){return SEV[s.toLowerCase().trim()];}
  document.querySelectorAll('table').forEach(function(tbl){
    var ths=tbl.querySelectorAll('thead th');
    ths.forEach(function(th,i){
      th.style.cursor='pointer'; if(!th.title)th.title='Click to sort';
      th.addEventListener('click',function(){
        var tb=tbl.tBodies[0]; if(!tb)return;
        var rows=[].slice.call(tb.children).filter(function(r){return r.tagName==='TR';});
        var asc=th.getAttribute('data-sort')!=='asc';
        ths.forEach(function(o){o.removeAttribute('data-sort');var s=o.querySelector('.sort-ar');if(s)s.remove();});
        rows.sort(function(a,b){
          var x=cellText(a,i),y=cellText(b,i),sx=sevRank(x),sy=sevRank(y),nx=asNum(x),ny=asNum(y),v;
          if(sx!==undefined&&sy!==undefined)v=sx-sy;                 // severity/tier by rank, not A-Z
          else if(nx!==null&&ny!==null)v=nx-ny;
          else v=x.localeCompare(y,undefined,{numeric:true,sensitivity:'base'});
          return asc?v:-v;
        });
        rows.forEach(function(r){tb.appendChild(r);});
        th.setAttribute('data-sort',asc?'asc':'desc');
        var ar=document.createElement('span');ar.className='sort-ar';ar.textContent=asc?' ▲':' ▼';th.appendChild(ar);
      });
    });
  });

  // Open every disclosure (sections AND folded finding-groups) so the print/PDF
  // output and "Expand all" reveal all content, including grouped host lists.
  window.ohOpenAll=function(){document.querySelectorAll('details').forEach(function(s){s.open=true;});};
})();
</script>"""

# TOC interactions + the narrow-screen "☰ Contents" overlay toggle. Appended only when
# REPORT_V2. Clicking a TOC entry highlights ONLY that entry (no scroll-spy) and lets native
# <details> fragment-navigation open + scroll to it; the floating Contents panel stays pinned.
_REPORT_V2_SCRIPT = """<script>
(function(){
  var links=[].slice.call(document.querySelectorAll('.toc a[data-target]'));
  if(links.length){
    // Highlight ONLY the entry the operator clicks — no scroll-spy auto-highlighting. The
    // clicked entry pops its section open and stays highlighted; the floating Contents panel
    // STAYS pinned (position:fixed) and follows you as you scroll (close it with ☰ Contents).
    links.forEach(function(a){a.addEventListener('click',function(){
      links.forEach(function(x){x.classList.remove('active');});
      a.classList.add('active');
      var t=document.getElementById(a.getAttribute('data-target'));if(t)t.open=true;
    });});
  }
  // Severity tiles: open the target <details> on click (plain href='#' links don't
  // trigger the TOC handler above, leaving the section collapsed and invisible).
  document.querySelectorAll('a.sevtile[href^="#"]').forEach(function(a){
    a.addEventListener('click',function(){
      var id=a.getAttribute('href').slice(1);
      var t=document.getElementById(id);if(t&&t.tagName==='DETAILS')t.open=true;
    });
  });
  var tg=document.getElementById('tocToggle');
  if(tg)tg.onclick=function(){document.body.classList.toggle('toc-open');};
  // "Filter" reveals/hides the per-section chip row (hidden by default).
  var ft=document.getElementById('filterToggle');
  if(ft)ft.onclick=function(){
    var open=document.body.classList.toggle('chips-open');
    ft.classList.toggle('on',open);
    ft.textContent=open?'Filter ▴':'Filter ▾';
  };
  // Download the .zip via fetch so the button can show a "Preparing…" state while the
  // server builds the bundle — a plain <a download> gives no feedback during that wait.
  var dl=document.getElementById('dlBtn');
  if(dl)dl.addEventListener('click',function(ev){
    ev.preventDefault();
    if(dl.getAttribute('data-busy'))return;
    dl.setAttribute('data-busy','1');
    var orig=dl.innerHTML;
    dl.classList.add('busy');
    dl.innerHTML='Preparing…';
    function done(msg,ms){
      dl.classList.remove('busy');dl.innerHTML=msg;
      setTimeout(function(){dl.innerHTML=orig;dl.removeAttribute('data-busy');},ms);
    }
    fetch(dl.href).then(function(r){
      if(!r.ok)throw new Error('HTTP '+r.status);
      return r.blob();
    }).then(function(blob){
      var url=URL.createObjectURL(blob);
      var a=document.createElement('a');
      a.href=url;a.download=dl.getAttribute('data-filename')||'report.zip';
      document.body.appendChild(a);a.click();a.remove();
      setTimeout(function(){URL.revokeObjectURL(url);},1500);
      done('Downloaded',2500);
    }).catch(function(){done('Failed — retry',3500);});
  });
})();
</script>"""


def _dork_findings_body(dork_findings: list[dict]) -> tuple[str, int]:
    """Render saved Google-dork runs as a report body. Returns (html, confident_count).

    Each finding's data_json holds {target, saved_at, runs:[{category, query, intent,
    description, results:[{title, link, snippet, reason, confidence, confident}]}]}.
    Confident (>=0.9) hits render as cards; the rest as a muted "shown just in case"
    URL list — mirroring the live Dorks tab split.
    """
    parts: list[str] = []
    confident_total = 0
    for f in dork_findings:
        try:
            data = json.loads(f.get("data_json") or "{}")
        except (ValueError, TypeError):
            data = {}
        runs = data.get("runs") or []
        queries = data.get("dorks") or []   # generated query list ("Save All as Finding")
        meta = []
        if data.get("target"):
            meta.append(f"target: {_esc(data['target'])}")
        if f.get("created_at"):
            meta.append(f"saved: {_esc(f.get('created_at'))}")
        if meta:
            parts.append(f"<div class='dim' style='margin-bottom:8px'>{' · '.join(meta)}</div>")
        # Generated query list (no SerpAPI results) — list the queries themselves.
        if not runs and queries:
            rows = "".join(
                f"<tr class='srow'><td style='font-family:monospace;font-size:12px'>{_esc(q.get('query', ''))}</td>"
                f"<td class='dim'>{_esc(q.get('description', ''))}</td></tr>"
                for q in queries)
            parts.append(_table(["dork query", "what it hunts"], rows))
        for d in runs:
            results = d.get("results") or []
            confident = [r for r in results if r.get("confident")]
            unsure = [r for r in results if not r.get("confident")]
            confident_total += len(confident)
            parts.append("<div class='block srow' style='margin-bottom:10px'>")
            parts.append(
                f"<h3 style='margin:0 0 2px'>{_esc(d.get('intent', '') or d.get('category', ''))}</h3>"
                f"<div class='dim' style='font-family:monospace;font-size:12px;margin-bottom:6px'>{_esc(d.get('query', ''))}</div>")
            if d.get("error"):
                parts.append(f"<div class='dim'>⚠ {_esc(d['error'])}</div></div>")
                continue
            for r in confident:
                conf = r.get("confidence")
                badge = f" <span class='dim'>({int(conf * 100)}%)</span>" if isinstance(conf, (int, float)) else ""
                reason = f"<div class='dim'>{_esc(r.get('reason', ''))}</div>" if r.get("reason") else ""
                snip = f"<div class='dim' style='margin-top:2px'>{_esc(r.get('snippet', ''))}</div>" if r.get("snippet") else ""
                parts.append(
                    "<div style='margin:6px 0'>"
                    f"<a href='{_safe_href(r.get('link', ''))}' target='_blank' rel='noopener'>{_esc(r.get('title', '') or r.get('link', ''))}</a>{badge}"
                    f"{reason}{snip}</div>")
            if unsure:
                links = "".join(
                    f"<li class='dim'><a href='{_safe_href(r.get('link', ''))}' target='_blank' rel='noopener'>{_esc(r.get('link', ''))}</a></li>"
                    for r in unsure)
                parts.append(
                    f"<div class='dim' style='margin-top:4px'>Not ≥90% — shown just in case ({len(unsure)})</div>"
                    f"<ul style='margin:2px 0'>{links}</ul>")
            if not confident and not unsure:
                parts.append("<div class='empty'>No results.</div>")
            parts.append("</div>")
    return ("".join(parts) if parts else "<div class='empty'>No dork findings saved.</div>"), confident_total


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}


def _manual_dork_entries(manual_findings: list[dict]) -> list[dict]:
    """Flatten operator-logged dork findings into {file, dork, link, severity},
    severity-sorted (critical first). Each finding holds one entry in data_json."""
    out: list[dict] = []
    for f in manual_findings:
        try:
            data = json.loads(f.get("data_json") or "{}")
        except (ValueError, TypeError):
            data = {}
        out.append({
            "file": str(data.get("file", "")), "dork": str(data.get("dork", "")),
            "link": str(data.get("link", "")), "severity": str(data.get("severity", "")).lower(),
        })
    out.sort(key=lambda e: _SEV_RANK.get(e["severity"], 5))
    return out


def _manual_dork_body(manual_findings: list[dict]) -> tuple[str, int]:
    """Full-report section body for operator-logged dork findings. Returns (html, count)."""
    entries = _manual_dork_entries(manual_findings)
    if not entries:
        return "<div class='empty'>No manually-logged dork findings.</div>", 0
    rows = "".join(
        f"<tr class='srow'><td style='text-transform:uppercase;color:{_SEV_COLOR.get(e['severity'], 'var(--muted)')};font-weight:700'>{_esc(e['severity'] or '—')}</td>"
        f"<td>{_esc(e['file'] or '—')}</td>"
        f"<td style='font-family:monospace;font-size:12px'>{_esc(e['dork'] or '—')}</td>"
        f"<td><a href='{_safe_href(e['link'])}' target='_blank' rel='noopener'>{_esc(e['link'] or '—')}</a></td></tr>"
        for e in entries)
    return _table(["severity", "file / finding", "dork used", "link"], rows), len(entries)


_SEV_COLOR = {"critical": "var(--sev-critical)", "high": "var(--sev-high)",
              "medium": "var(--sev-medium)", "low": "var(--sev-low)"}


def _dork_verified_body(verified_findings: list[dict]) -> tuple[str, int]:
    """Render Claude-Code-verified high-value dork findings. Returns (html, count)."""
    parts: list[str] = []
    total = 0
    for f in verified_findings:
        try:
            data = json.loads(f.get("data_json") or "{}")
        except (ValueError, TypeError):
            data = {}
        items = data.get("findings") or []
        meta = []
        if data.get("target"):
            meta.append(f"target: {_esc(data['target'])}")
        meta.append("mode: active (pages fetched)" if data.get("active") else "mode: hybrid (off-site fetched)")
        if f.get("created_at"):
            meta.append(f"verified: {_esc(f.get('created_at'))}")
        parts.append(f"<div class='dim' style='margin-bottom:8px'>{' · '.join(_esc(m) for m in meta)}</div>")
        if not items:
            parts.append("<div class='empty'>Nothing assessed as high-value.</div>")
            continue
        for it in items:
            total += 1
            sev = str(it.get("severity", "")).lower()
            color = _SEV_COLOR.get(sev, "var(--muted)")
            badge = (f"<span style='font-family:monospace;font-size:11px;font-weight:700;"
                     f"color:{color}'>{_esc(sev.upper() or 'N/A')}</span>")
            fetched = " · fetched ✓" if it.get("fetched") else " · snippet-only"
            parts.append(
                "<div class='block srow' style='margin-bottom:10px'>"
                f"<div style='margin-bottom:2px'>{badge} <span class='dim'>{_esc(it.get('intent', ''))}{fetched}</span></div>"
                f"<div style='font-weight:600'>{_esc(it.get('what_it_is', ''))}</div>"
                f"<div style='margin:2px 0'><a href='{_safe_href(it.get('link', ''))}' target='_blank' rel='noopener'>{_esc(it.get('title', '') or it.get('link', ''))}</a></div>"
                + (f"<div class='dim'>Evidence: {_esc(it.get('evidence', ''))}</div>" if it.get('evidence') else "")
                + (f"<div class='dim'>Recommend: {_esc(it.get('recommend', ''))}</div>" if it.get('recommend') else "")
                + "</div>")
    return ("".join(parts) if parts else "<div class='empty'>No verified findings.</div>"), total


def rewrite_screenshot_urls(html_str: str, eng_id: str) -> str:
    """Point the report's screenshot <img>/links at bundle-relative paths instead of the
    live /api endpoint, so the report renders offline from a downloaded folder."""
    if not eng_id:
        return html_str
    return html_str.replace(f"/api/osint/screenshot/{eng_id}/", "screenshots/")


_FIND_SEV_COLOR = {"critical": "var(--sev-critical)", "high": "var(--sev-high)", "medium": "var(--sev-medium)",
                   "low": "var(--sev-low)", "info": "var(--sev-info)"}

# Rating-badge colours with HARD fallbacks so the CVSS/severity chip renders identically in
# the exec (bronze) and full (dark) reports, whichever CSS var set is in scope.
_RATING_COLOR = {"critical": "var(--sev-critical, #cc1b28)", "high": "var(--sev-high, #b45000)",
                 "medium": "var(--sev-medium, #8a7000)", "low": "var(--sev-low, #00795a)",
                 "info": "var(--sev-info, #0063a6)"}


def _finding_cve_meta(f: dict) -> tuple[str, object, str]:
    """(primary_cve_id, cvss, severity_band) when a finding maps to a CVE, else ('', None, '').

    Reuses the finding's OWN cvss/severity first, then fills any gap from the offline CVE DB
    (`cve_db.grade` — a single local SQLite read). Never invents CVE text: a finding with no
    CVE id resolves to ('', None, '') so the caller falls back to plain title/description."""
    raw = f.get("cve_ids")
    if isinstance(raw, str):
        raw = [raw] if raw else []
    ids = [c for c in (str(x).strip().upper() for x in (raw or [])) if _CVE_ID_RE.match(c)]
    if not ids:
        return "", None, ""
    cid = ids[0]
    cvss = f.get("cvss")
    sev = (f.get("severity") or "").strip()
    if cvss is None or not sev:
        try:
            from src.osint import cve_db
            g = cve_db.grade(cid) or {}
        except Exception:
            g = {}
        if cvss is None:
            cvss = g.get("cvss")
        if not sev:
            sev = g.get("severity") or ""
    band = _cve_severity(cvss, sev) if (cvss is not None or sev) else ""
    return cid, cvss, band


def _cve_rating_chip(cvss, band: str) -> str:
    """Compact CVSS-score + severity-band rating badge, coloured by band. '' when there is
    neither a score nor a band, so a non-CVE finding shows no empty chip."""
    if cvss is None and not band:
        return ""
    txt = ""
    if cvss is not None:
        try:
            txt = f"CVSS {float(cvss):g}"
        except (TypeError, ValueError):
            txt = f"CVSS {str(cvss)}"
    if band:
        txt = (txt + " · " if txt else "") + band.upper()
    color = _RATING_COLOR.get((band or "").lower(), "var(--muted, #888)")
    return (f"<span style='font-family:var(--mono);font-size:10px;font-weight:700;"
            f"padding:1px 7px;border-radius:10px;text-transform:uppercase;letter-spacing:0.04em;"
            f"color:{color};border:1px solid {color};"
            f"background:color-mix(in srgb, {color} 12%, transparent)'>{_esc(txt)}</span>")


def _promoted_findings_html(engagement_id: str) -> tuple[int, str]:
    """(count, html) for the report's Findings section — the operator-PROMOTED findings from the
    unified store (funnel nuclei/CVE/exposure/attack-surface + OSINT), grouped most-severe first.
    Returns (0, '') when nothing is promoted, so the caller can drop the section."""
    items = promoted_findings_enriched(engagement_id)
    if not items:
        return 0, ""
    h = ["<div class='block'>"]
    for f in items:
        sev = (f.get("severity") or "info").lower()
        color = _FIND_SEV_COLOR.get(sev, "var(--text-muted)")
        h.append(f"<div style='margin:0 0 12px;padding:8px 10px;border:1px solid var(--border);"
                 f"background:color-mix(in srgb, {color} 8%, var(--surface));border-radius:6px'>")
        # When the finding maps to a CVE, present it professionally: the CVE id (linked) and a
        # CVSS + severity-band rating badge sit next to the finding name; the CVE description and
        # recommendation follow below. Non-CVE findings fall back to plain title/description.
        cve_id, cvss, band = _finding_cve_meta(f)
        cve_html = ((_cve_id_link(cve_id) + _cve_rating_chip(cvss, band)) if cve_id else "")
        h.append("<div style='display:flex;gap:8px;align-items:baseline;flex-wrap:wrap'>"
                 f"<span style='font-family:var(--mono);font-size:10px;letter-spacing:0.05em;"
                 f"text-transform:uppercase;color:{color}'>{_esc(sev)}</span>"
                 f"<b>{_esc(f.get('title', ''))}</b>"
                 + cve_html
                 + (f"<span class='dim'>· {_esc(f.get('asset', ''))}</span>" if f.get("asset") else "")
                 + "</div>")
        if f.get("endpoint"):
            h.append(f"<div class='dim' style='font-family:var(--mono);font-size:11px'>{_esc(f['endpoint'])}</div>")
        if f.get("description"):
            h.append(f"<div style='margin-top:3px'>{_esc(f['description'])}</div>")
        if f.get("remediation"):
            h.append(f"<div class='dim' style='margin-top:3px'><b>Recommendation:</b> {_esc(f['remediation'])}</div>")
        meta = []
        # CVSS + CVE id already read next to the title for CVE findings — don't repeat them here.
        if not cve_id:
            if f.get("cvss") is not None:
                meta.append(f"CVSS {f['cvss']}")
            cves = f.get("cve_ids")
            if cves:
                meta.append(", ".join(cves) if isinstance(cves, list) else str(cves))
        if f.get("source"):
            meta.append(f"source: {f['source']}")
        if meta:
            h.append(f"<div class='dim' style='margin-top:2px;font-size:11px'>{_esc(' · '.join(meta))}</div>")
        h.append("</div>")
    h.append("</div>")
    return len(items), "".join(h)


# ── Surus (loud offensive scan) section — shared by every report + the standalone ──
# Driven by the findings-bridge, not raw osint_findings blobs: the store already
# normalizes both Surus paths (deterministic /run and AI-driven /run/start) into
# surus-nuclei / surus-cve / surus-path findings, so this reads one consistent shape.
_SURUS_SOURCES = ("surus-nuclei", "surus-cve", "surus-path")


def _surus_findings(engagement_id: str) -> list[dict]:
    """Every active Surus-derived finding for the engagement (nuclei vulns, correlated CVEs,
    exposed paths), most-severe first. Empty on any load error so callers drop the section."""
    if not engagement_id:
        return []
    try:
        from src import findings_store
        items = findings_store.list_findings(engagement_id)
    except Exception:
        log.warning("could not load Surus findings", exc_info=True)
        return []
    return [f for f in items if (f.get("source") or "") in _SURUS_SOURCES]


def _surus_commands(engagement_id: str) -> list[dict]:
    """Every tool command the Surus pass recorded to the audit trail for this engagement, in
    execution order. Surus scopes its subprocess auditing under agent_name 'surus' (see
    src/api/routes/surus.py → audit_context), so we select exactly those 'executed' rows.
    Returns [{command, target, timestamp}]. Empty on any error, so the caller drops the
    section."""
    if not engagement_id:
        return []
    try:
        from src.database import get_conn
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT command, target, timestamp FROM audit_log "
                "WHERE engagement_id=? AND event_type='executed' AND agent_name LIKE 'surus%' "
                "ORDER BY timestamp ASC, id ASC",
                (engagement_id,)).fetchall()
        return [dict(r) for r in rows]
    except Exception:
        log.warning("could not load Surus commands", exc_info=True)
        return []


def _surus_section_html(engagement_id: str, items: list[dict] | None = None) -> tuple[int, str]:
    """(count, html) for the Surus / Offensive Scan section: a severity roll-up strip, then
    Nuclei vulnerabilities, correlated CVEs, and exposed paths as separate tables. Returns
    (0, '') when Surus produced nothing, so the caller can drop the section."""
    items = _surus_findings(engagement_id) if items is None else items
    if not items:
        return 0, ""
    sev_color = {"critical": "var(--sev-critical)", "high": "var(--sev-high)", "medium": "var(--sev-medium)",
                 "low": "var(--sev-low)", "info": "var(--sev-info)"}
    nuclei = [f for f in items if f.get("source") == "surus-nuclei"]
    cves = [f for f in items if f.get("source") == "surus-cve"]
    paths = [f for f in items if f.get("source") == "surus-path"]

    # Severity roll-up across all Surus findings.
    counts: dict[str, int] = {}
    for f in items:
        s = (f.get("severity") or "info").lower()
        counts[s] = counts.get(s, 0) + 1
    strip = " · ".join(f"<span style='color:{sev_color.get(s, 'var(--muted)')};font-weight:600'>"
                       f"{counts[s]} {_esc(s)}</span>"
                       for s in ("critical", "high", "medium", "low", "info") if counts.get(s))
    parts = [f"<div class='dim' style='margin-bottom:8px'>{len(items)} finding(s) from the loud "
             f"offensive pass · {strip}</div>"]

    def _sev_cell(f) -> str:
        s = (f.get("severity") or "info").lower()
        return (f"<span style='color:{sev_color.get(s, 'var(--muted)')};font-weight:600;"
                f"text-transform:uppercase'>{_esc(s)}</span>")

    if nuclei:
        rows = "".join(
            "<tr class='srow'>"
            f"<td>{_sev_cell(f)}</td>"
            f"<td>{_esc(f.get('title', ''))}</td>"
            f"<td>{_esc(f.get('asset', ''))}</td>"
            f"<td style='word-break:break-all'>{_esc(f.get('endpoint', ''))}</td></tr>"
            for f in nuclei)
        parts.append("<h3>Vulnerabilities (Nuclei)</h3>")
        parts.append(_table(["severity", "finding", "host", "endpoint"], rows))
    if cves:
        rows = "".join(
            "<tr class='srow'>"
            f"<td>{_cve_id_link((f.get('cve_ids') or [f.get('unique_id_from_tool', '')])[0])}</td>"
            f"<td>{_sev_cell(f)}</td>"
            f"<td>{_esc(str(f.get('cvss')) if f.get('cvss') is not None else '')}</td>"
            f"<td>{_esc(f.get('asset', ''))}</td></tr>"
            for f in cves)
        parts.append("<h3>Correlated CVEs</h3>")
        parts.append(_table(["cve", "severity", "cvss", "host"], rows))
    if paths:
        rows = "".join(
            "<tr class='srow'>"
            f"<td>{_esc(f.get('title', '').replace('Exposed path ', '')) or '/'}</td>"
            f"<td>{_esc(f.get('asset', ''))}</td>"
            f"<td style='word-break:break-all'>{_esc(f.get('endpoint', ''))}</td></tr>"
            for f in paths)
        parts.append("<h3>Exposed Paths</h3>")
        parts.append(_table(["path", "host", "endpoint"], rows))
    return len(items), "".join(parts)


def _node_findings_count(n) -> int:
    """Per-host finding tally the loud Deep stage produced — nuclei matches + exposed common
    paths + ffuf content hits. Mirrors the Active tab's per-row count (active_funnel._node_dict)."""
    nuclei = n.data.get("nuclei") or {}
    return int(nuclei.get("count") or 0) + len(n.data.get("paths") or []) + len(n.data.get("fuzz") or [])


def _node_label(n) -> str:
    """One-line descriptor for a funnel host: recognized product fingerprint, else the
    operator/AI site-type, else the page title, else the server banner."""
    fps = [f.get("product") for f in (n.data.get("fingerprints") or [])
           if isinstance(f, dict) and f.get("product")]
    if fps:
        return ", ".join(dict.fromkeys(fps))
    op = (n.data.get("operator_type") or "").strip()
    if op:
        return op
    ai = n.data.get("ai_type") or {}
    if isinstance(ai, dict) and (ai.get("type") or "").strip():
        return ai["type"]
    return (n.data.get("title") or n.data.get("server") or "").strip()


def _active_recon_html(engagement_id: str) -> tuple[int, str]:
    """(count, html) for the report's Active Recon section — a summary of the staged active-recon
    funnel: coverage stats (mirroring the Active tab's four cards), the severity strip of active-
    derived promoted findings, and a compact top-priority-hosts highlight. NOT the full host
    inventory. Returns (0, '') when there's no funnel, so the caller can drop the section."""
    from src.osint.active_funnel.model import STAGE_ORDER, Stage
    from src.osint.active_funnel.store import load_funnel
    try:
        funnel = load_funnel(engagement_id)
    except Exception:
        log.warning("could not load funnel for report", exc_info=True)
        return 0, ""
    if not funnel.nodes:
        return 0, ""

    nodes = list(funnel.nodes.values())
    surface = len(nodes)
    _live = STAGE_ORDER.index(Stage.LIVENESS)
    # Alive = hosts that ever passed the liveness gate (answered http/s), counted over ALL nodes so
    # it doesn't shrink once Select eliminates the non-picked ones — matches the Active tab's stat.
    alive_stat = sum(1 for n in nodes if STAGE_ORDER.index(n.stage) >= _live)
    selected = funnel.counts().get("select", 0)
    # Findings = per-host finding counts summed over alive nodes (the Active tab's "Findings" card).
    findings = sum(_node_findings_count(n) for n in funnel.alive_nodes())

    stat_row = "<div style='display:flex;gap:10px;margin:2px 0 14px;flex-wrap:wrap'>" + "".join(
        "<div style='flex:1;min-width:92px;text-align:center;padding:10px 8px;border:1px solid "
        "var(--border);border-radius:6px;background:var(--surface)'>"
        f"<div style='font-family:var(--mono);font-size:22px;color:var(--purple-bright)'>{val}</div>"
        f"<div style='font-size:10px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)'>"
        f"{lab}</div></div>"
        for val, lab in ((surface, "Surface"), (alive_stat, "Alive"),
                         (selected, "Selected"), (findings, "Findings"))) + "</div>"
    method = ("Active reconnaissance ran a staged funnel over the discovered surface "
              "(passive seed → liveness → fingerprint → ports → deep), narrowing "
              "hosts at each stage so the loud stages only engaged selected, high-value targets.")
    parts = [stat_row, f"<div class='dim' style='margin:0 0 12px'>{_esc(method)}</div>"]

    # Severity strip over the ACTIVE-derived promoted findings (source starts with 'funnel').
    try:
        from src import findings_store
        promoted = findings_store.list_findings(engagement_id, promoted_only=True)
    except Exception:
        promoted = []
    active_findings = [f for f in promoted if (f.get("source") or "").startswith("funnel")]
    if active_findings:
        from src import findings_store as _fs
        sev_counts = _fs.severity_rollup(active_findings)["counts"]
        strip = "<div class='sevstrip'>"
        for cls, key, lab in (("crit", "critical", "Critical"), ("high", "high", "High"),
                              ("med", "medium", "Medium"), ("low", "low", "Low")):
            num = sev_counts.get(key, 0)
            z = " z" if not num else ""
            strip += (f"<div class='sevtile {cls}{z}'><span class='n'>{num}</span>"
                      f"<span class='l'>{_esc(lab)}</span></div>")
        strip += "</div>"
        parts.append(strip)

    # Top-priority hosts by EASM score — a compact highlight, NOT the full inventory (no ports,
    # screenshots, or fingerprint chips).
    ranked = sorted(
        funnel.alive_nodes(),
        key=lambda n: n.data.get("score") if isinstance(n.data.get("score"), (int, float)) else -1,
        reverse=True)[:10]
    if ranked:
        rows = "".join(
            f"<tr><td style='font-family:var(--mono)'>{_esc(n.value)}</td>"
            f"<td>{int(n.data['score']) if isinstance(n.data.get('score'), (int, float)) else '—'}</td>"
            f"<td>{_esc(_node_label(n) or '—')}</td></tr>"
            for n in ranked)
        parts.append("<h3>Top-priority hosts</h3>")
        parts.append(_table(["Host", "Priority", "Label"], rows))

    return surface, "".join(parts)


def build_report_bundle(eng: dict, runs: list[dict], findings: list[dict],
                        commands: list[dict] | None = None,
                        theme: dict | None = None, redact: bool = True) -> bytes:
    """Self-contained .zip of the full OSINT report for offline viewing.

    Contains index.html (inline CSS + JS, screenshot URLs rewritten to relative) plus the
    screenshots/ folder it references. Unzip and open index.html — the full, interactive
    report works with no server. Returns the zip bytes.

    ``redact`` (default on) masks live credentials before the report is written into the
    hand-off zip — this copy is explicitly built to be handed to anyone off-box.
    """
    eng_id = eng.get("id", "")
    # for_bundle=True drops the in-report "Download" link — this IS the downloaded
    # copy, so a link back to the live /report/bundle endpoint would be dead offline.
    page = _build_report_html(eng, runs, findings, commands=commands, theme=theme,
                              for_bundle=True, redact=redact)
    page = rewrite_screenshot_urls(page, eng_id)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.html", page)
        shot_dir = screenshot_svc.SHOT_ROOT / eng_id if eng_id else None
        if shot_dir and shot_dir.is_dir():
            from src.safeguards import artifact_store, secrets
            for p in sorted(shot_dir.glob("*.png")):
                # Ship plaintext PNGs in the offline bundle: decrypt an at-rest-encrypted file,
                # pass a legacy plaintext one through. Skip (don't abort the whole report) if the
                # vault is locked so an encrypted shot can't be decrypted.
                try:
                    data = artifact_store.read_bytes(p)
                except secrets.SecretsError:
                    continue
                if data is not None:
                    z.writestr(f"screenshots/{p.name}", data)
    return buf.getvalue()


def _dns_records_html(dns: dict) -> tuple[int, str]:
    """(record_count, html) for the DNS Records section — grouped by record type, TXT records
    annotated with a service ID (two-pass: word bank first, LLM for any unknowns). Returns
    (0, '') for empty input so the caller can drop the section. Module-level so the section
    registry and other builders can reuse it."""
    if not dns:
        return 0, ""
    from src.api.routes.report_common import annotate_txt, annotate_txt_llm
    _TYPE_ORDER = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "SRV"]

    # Pass 1: collect all TXT values and word-bank annotations; track unknowns.
    all_txt: dict[str, str] = {}   # value → annotation (empty = unknown)
    for _tgt, recs in dns.items():
        for v in (recs.get("TXT") or []):
            val = str(v).split("  ·")[0].strip()
            if val not in all_txt:
                all_txt[val] = annotate_txt(val)
    unknowns = [v for v, ann in all_txt.items() if not ann]
    if unknowns:
        llm_ann = annotate_txt_llm(unknowns)
        all_txt.update(llm_ann)

    # Pass 2: render grouped by type.
    parts, dns_n = [], 0
    for tgt, recs in dns.items():
        parts.append(f"<h3>{_esc(tgt)}</h3>")
        sorted_types = sorted(recs.keys(), key=lambda t: (_TYPE_ORDER.index(t) if t in _TYPE_ORDER else 99, t))
        for rt in sorted_types:
            vals = recs[rt]
            if not vals:
                continue
            is_txt = (rt == "TXT")
            hdrs = ["value", "ttl", "service / protocol"] if is_txt else ["value", "ttl"]
            rrows = ""
            for v in vals:
                dns_n += 1
                value, _, ttl = str(v).partition("  ·")
                ttl_cell = _esc(ttl.replace("TTL", "").strip()) if ttl else "—"
                if is_txt:
                    ann = all_txt.get(value.strip(), "")
                    ann_cell = f"<span style='color:var(--yellow)'>{_esc(ann)}</span>" if ann else "<span class='dim'>—</span>"
                    rrows += (f"<tr class='srow'><td>{_esc(value.strip())}</td>"
                              f"<td class='dim'>{ttl_cell}</td><td>{ann_cell}</td></tr>")
                else:
                    rrows += (f"<tr class='srow'><td>{_esc(value.strip())}</td>"
                              f"<td class='dim'>{ttl_cell}</td></tr>")
            parts.append(f"<h4 style='margin:10px 0 3px;color:var(--purple-dim)'>{_esc(rt)}</h4>")
            parts.append(_table(hdrs, rrows))
    return dns_n, "".join(parts)


def _people_table_html(people: list[dict]) -> str:
    """Inner HTML for the People / Org Contacts section: role/source breakdown bars, an
    explanatory note, and the named-individuals table. Assumes a non-empty `people` list
    (caller gates on presence). Module-level for reuse by the section registry."""
    def _pemail(p: dict) -> str:
        ems = ", ".join(p.get("emails") or [])
        if not ems:
            return "—"
        st = p.get("email_status")
        if st == "candidate":
            tag = " <span class='dim'>(candidate)</span>"
        elif st == "verified":
            tag = " <span class='dim'>(verified)</span>"
        else:
            tag = ""
        return _esc(ems) + tag
    rows = "".join(
        f"<tr class='srow'><td>{_esc(p.get('name', ''))}</td>"
        f"<td>{_esc(p.get('title', '') or '—')}</td>"
        f"<td>{_pemail(p)}</td>"
        f"<td>{_esc(', '.join(p.get('phones') or []) or '—')}</td>"
        f"<td>{_esc(p.get('source', ''))}</td></tr>"
        for p in people)
    cand = sum(1 for p in people if p.get("email_status") == "candidate")
    veri = sum(1 for p in people if p.get("email_status") == "verified")
    note = ("<div class='dim' style='margin-bottom:6px'>Named individuals tied to the "
            "organization — execs/directors (SEC), network POCs (ARIN), and employees "
            "scraped from LinkedIn profile titles (Bing) / Hunter.io. "
            + (f"<b>{cand}</b> email(s) are <b>candidates</b> permuted from the org's format "
               "(verify before use). " if cand else "")
            + (f"<b>{veri}</b> email(s) are <b>verified</b> (domain MX confirmed). " if veri else "")
            + "Social-engineering surface.</div>")
    return (_people_breakdown_html(people) + note
            + _table(["name", "title / role", "email", "phone", "source"], rows))


def _breach_table_html(breach_creds: list[dict], redact: bool = True) -> tuple[int, str]:
    """(record_count, html) for the Breached Credentials section. Uses the shared flatten
    (report_common.flatten_breach_creds); rendering stays report-specific. Returns (0, '')
    when nothing flattens out. Module-level for reuse by the section registry.

    When ``redact``, the plaintext password and hash cells (arbitrary strings no pattern
    can catch) are masked structurally on the RAW value before escaping."""
    ordered, srcs, match_modes, emails_seen = flatten_breach_creds(breach_creds)
    if not ordered:
        return 0, ""

    def _m(v: str) -> str:
        return secrets_scan.mask_value(v) if (redact and v) else v

    rows = "".join(
        f"<tr class='srow'><td>{_esc(r['email'])}</td>"
        f"<td class='pw'>{_esc(_m(r['pw'])) or '—'}</td>"
        f"<td class='hash'>{_esc(_m(r['hash'])) or '—'}</td>"
        f"<td class='htype'>{_esc(_identify_hash(r['hash'])) if r['hash'] else '—'}</td>"
        f"<td>{_esc(r['src']) or '—'}</td>"
        f"<td class='dim'>{_esc(r['year']) or '—'}</td></tr>"
        for r in ordered)
    plain = sum(1 for r in ordered if r["pw"])
    note = (f"<div class='dim' style='margin-bottom:6px'>{len(emails_seen)} selected identit(y/ies) checked via "
            f"{_esc(', '.join(srcs) or 'breach lookup')} ({_esc('/'.join(match_modes) or 'exact')} "
            f"match) — {len(ordered)} breach record(s), {plain} with a plaintext password. Try these directly "
            f"(credential stuffing / spray).</div>")
    return len(ordered), note + _table(["email", "password", "hash", "type", "source / breach", "year"], rows)


def _count_masked_cred_fields(a: dict, breach_findings: list[dict]) -> int:
    """How many KNOWN credential cells (breach passwords/hashes + Dehashed result cells) the
    redaction masked — drives the banner's "N credential field(s)" count. Computed from the
    source data (not the rendered table) so it stays deterministic and thread-safe."""
    n = 0
    for r in flatten_breach_creds(a.get("breach_creds") or [])[0]:
        n += 1 if r["pw"] else 0
        n += 1 if r["hash"] else 0
    for f in breach_findings:
        try:
            d = json.loads(f.get("data_json") or "{}")
        except (ValueError, TypeError):
            d = {}
        for row in (d.get("dehashed_results") or []):
            if not isinstance(row, dict):
                continue
            n += 1 if row.get("password") else 0
            n += 1 if (row.get("hashed_password") or row.get("hash")) else 0
    return n


def _build_report_html(eng: dict, runs: list[dict], findings: list[dict],
                       commands: list[dict] | None = None,
                       theme: dict | None = None, want_print: bool = False,
                       for_bundle: bool = False, tz: str = "UTC", hour: str = "24",
                       include: set[str] | None = None, redact: bool = True) -> str:
    commands = commands or []
    breach_findings = [f for f in findings if f.get("source") in ("dehashed", "hibp", "breach")]
    dork_findings = [f for f in findings if f.get("source") in ("dork", "dorks")]
    verified_findings = [f for f in findings if f.get("source") == "dork_verified"]
    manual_dork_findings = [f for f in findings if f.get("source") == "dork_manual"]
    # Recon-type entries (subdomains/assets, e.g. imported from Pentest-Tools) are NOT
    # operator findings — they belong to the Subdomains section, not Manual Findings.
    manual_findings = [f for f in findings
                       if f not in breach_findings and f not in dork_findings
                       and f not in verified_findings and f not in manual_dork_findings
                       and f.get("finding_type") not in ("subdomain", "asset")
                       # Surus raw run rows get their own section (below), not the manual blob.
                       and f.get("source") not in ("asset_score", "initial_access", "surus")]
    a = _aggregate_findings(runs)
    # Report only subdomains that RESOLVED to an IP (operator preference) — the same
    # IP-centric filter the DNS map uses; unresolved CT/PTR noise is excluded.
    subs = {h: e for h, e in (a["subs"] or {}).items() if e.get("ips")}
    ports, web = a["ports"], a["web"]
    scan_cmds = _scan_commands(runs)
    total_cmds = len(scan_cmds) + len(commands)
    eng_id = eng.get("id", "")
    shots = screenshot_svc.list_screenshots(eng_id) if eng_id else []

    # Full/operator report follows the live SYSTEM theme (dark, oxblood, etc.) passed
    # in via query params — we intentionally DON'T append _REPORT_THEME_CSS (the fixed
    # light-bronze override), unlike the Executive/parser/autopilot reports which keep
    # it as their clean client-facing palette.
    css = _report_root_css(theme) + _REPORT_RULES + _REPORT_PRINT_CSS
    if REPORT_V2:
        css += _REPORT_V2_CSS
    if REPORT_DEDUPE:
        css += _REPORT_DEDUPE_CSS

    h: list[str] = []
    h.append(report_head_open(f"{_BRAND} — Technical Report — {_esc(eng.get('name', 'Engagement'))}", css))

    # Classic keeps a floating action button; v2 folds it into the slim sticky search
    # bar rendered lower down. Both offer "Download" (a self-contained .zip of this
    # report) rather than browser Print-to-PDF; suppressed in the offline bundle copy.
    if not REPORT_V2 and not for_bundle:
        h.append("<div class='toolbar'>"
                 f"<a class='dl' href='/api/osint/report/bundle/{_esc(eng_id)}' download "
                 "title='Download this report as a self-contained .zip'>↓ Download</a></div>")
    h.append("<div class='wrap'>")

    # Header / brand
    h.append(f"<div class='brand'>{_BRAND}</div>")
    h.append(f"<h1>Technical Report — {_esc(eng.get('name', 'Engagement'))}</h1>")
    h.append(f"<div class='meta'>Generated: {_esc(fmt_ts(_now(), tz, hour))} by {_BRAND}</div>")
    h.append(f"<div class='meta'>Engagement ID: {_esc(eng.get('id', ''))}</div>")
    # Placeholder for the redaction banner — filled in (or emptied) after the final
    # secrets sweep at the end of the function, once the mask counts are known.
    h.append(_REDACT_BANNER_MARK)

    # Summary cards. In v2 each tile deep-links to its section (native <details>
    # auto-opens on fragment nav); a severity roll-up sits above them so "is
    # anything bad here?" is answerable at a glance, before any scrolling.
    _cards = [(len(subs), "Subdomains", "Subdomains"), (len(ports), "Open ports", "Open Ports"),
              (len(web), "Web services", "Web Services"), (len(a["emails"]), "Emails", "Emails"),
              (len(shots), "Screenshots", "Screenshots"), (len(breach_findings), "Breach", "Breach Results"),
              (total_cmds, "Commands", "Commands"), (len(runs), "Scans", "Raw Findings")]
    if REPORT_V2:
        # Headline severity reflects the engagement's PROMOTED findings — the same set this
        # report renders and that the Findings tab / Findings Report / chat report — so the
        # top-of-report count is consistent across the product. (It was Nuclei-scan-only before,
        # which disagreed with everything else, e.g. 2-crit here vs 11-crit in the Findings tab.)
        try:
            from src import findings_store as _fs
            _promoted = _fs.list_findings(eng.get("id", ""), promoted_only=True)
            sev = _fs.severity_rollup(_promoted)["counts"]
        except Exception:
            _promoted, sev = [], {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        kev = sum(1 for p in (a.get("cves") or []) for c in (p.get("cves") or []) if c.get("kev"))
        if _promoted or a.get("cves"):
            # crit/high/med/low deep-link to the Findings section they now summarize; KEV keeps
            # its own link to CVE Correlation (a distinct, CVE-specific metric).
            find_id, cve_id = _sec_id("Findings"), _sec_id("CVE Correlation")
            h.append("<div class='sevstrip'>")
            for cls, num, lab, tgt in [("crit", sev.get("critical", 0), "Critical", find_id),
                                       ("high", sev.get("high", 0), "High", find_id),
                                       ("med", sev.get("medium", 0), "Medium", find_id),
                                       ("low", sev.get("low", 0), "Low", find_id),
                                       ("kev", kev, "KEV CVEs", cve_id)]:
                z = " z" if not num else ""
                h.append(f"<a class='sevtile {cls}{z}' href='#{tgt}'>"
                         f"<span class='n'>{num}</span><span class='l'>{lab}</span></a>")
            total_sev = sum(sev.get(k, 0) for k in ("critical", "high", "medium", "low")) + kev
            if not total_sev:
                h.append("<a class='sevtile clean' href='#" + find_id + "'>"
                         "<span class='n'>0</span><span class='l'>Flagged</span></a>")
            h.append("</div>")
        h.append("<div class='cards'>")
        for n, label, tgt in _cards:
            if REPORT_HIDE_EMPTY and not n:      # its section was dropped — no dead tile/link
                continue
            h.append(f"<a class='card' href='#{_sec_id(tgt)}'><div class='n'>{n}</div>"
                     f"<div class='l'>{label}</div></a>")
        h.append("</div>")
    else:
        h.append("<div class='cards'>")
        for n, label, _tgt in _cards:
            if REPORT_HIDE_EMPTY and not n:
                continue
            h.append(f"<div class='card'><div class='n'>{n}</div><div class='l'>{label}</div></div>")
        h.append("</div>")

    # ── Build sections: (name, count, body, open_). Core sections always show;
    #    enrichment sections only when they have data. ──
    sections: list[tuple] = []

    # Approved engagement methodology — the human-reviewed plan the assessment
    # followed. Leads the report; only shown once it reached 'approved'.
    try:
        from src import methodology as _method
        _m = _method.load(eng.get("id", ""))
        if _m.get("status") == "approved" and (_m.get("content") or "").strip():
            sections.append(("Methodology", 1, _md_lite(_m["content"]), True))
    except Exception:
        log.warning("could not load methodology for report", exc_info=True)

    # Findings (the findings-bridge): operator-PROMOTED findings from every source — the active
    # funnel's nuclei/CVE/exposure/attack-surface signals plus OSINT. Leads the body when present.
    _find_n, _find_body = _promoted_findings_html(eng.get("id", ""))
    if _find_n:
        sections.append(("Findings", _find_n, _find_body, True))

    # Active Recon — first-class summary of the staged active-recon funnel (coverage stats,
    # active-finding severity, top-priority hosts). Follows Findings; omitted when no funnel.
    _ar_n, _ar_body = _active_recon_html(eng.get("id", ""))
    if _ar_n:
        sections.append(("Active Recon", _ar_n, _ar_body, True))

    # Attack-surface leaderboard (Frogy/Orbis scoring) — riskiest assets first.
    try:
        from src.scoring.persist import load_surface
        _surf = load_surface(eng.get("id", ""))
        if _surf["assets"]:
            _bandcol = {"critical": "var(--sev-critical, #cc1b28)", "high": "var(--sev-high, #b45000)", "medium": "var(--sev-medium, #8a7000)", "low": "var(--sev-low, #00795a)"}
            note = (f"<div class='dim' style='margin-bottom:6px'>Attack-surface score "
                    f"<b>{_surf['report_score']}</b>/100 (mean of the top-5 assets). Per-asset score = "
                    f"summed, capped Sensitivity + Exposure + Hygiene signals; top signals shown.</div>")
            rows = "".join(
                "<tr>"
                f"<td><b>{_esc(a.get('host', ''))}</b>{' · apex' if a.get('is_apex') else ''}</td>"
                f"<td><b style='color:{_bandcol.get(a.get('band'), '#7f8c8d')}'>{a.get('score', 0)}</b>"
                f" <span class='dim'>({_esc(a.get('band', ''))})</span></td>"
                f"<td class='pw'>{_esc(', '.join(b['desc'] for b in (a.get('breakdown') or [])[:6]) or '—')}</td>"
                "</tr>"
                for a in _surf["assets"][:10])
            sections.append(("Attack Surface Leaderboard", len(_surf["assets"]),
                             note + _table(["asset", "score", "top signals"], rows), True))
    except Exception:
        log.warning("could not load attack-surface leaderboard", exc_info=True)

    # Initial-access target ranking (LLM red-team triage) — highest-priority first.
    try:
        from src.scoring.persist import load_ranking
        _ia = load_ranking(eng.get("id", ""))
        if _ia.get("targets"):
            _tiercol = {"critical": "var(--sev-critical, #cc1b28)", "high": "var(--sev-high, #b45000)", "medium": "var(--sev-medium, #8a7000)", "low": "var(--sev-low, #00795a)"}
            note = ("<div class='dim' style='margin-bottom:6px'>Ranked by what a red-team operator "
                    "should hit first for initial access (screenshot + recon evidence).</div>")
            if _ia.get("analysis_mode") == "metadata_only" and _ia.get("warning"):
                note += f"<div class='dim' style='margin-bottom:6px'>⚠ {_esc(_ia['warning'])}</div>"
            rows = "".join(
                "<tr>"
                f"<td><b style='color:{_tiercol.get(t.get('tier'), '#7f8c8d')}'>{_esc(str(t.get('tier', '')).upper())}</b></td>"
                f"<td><b>{_esc(t.get('host', ''))}</b>{'' if t.get('is_web') else ' · non-web'}</td>"
                f"<td>{_esc(t.get('reason', '')) or '—'}</td>"
                f"<td class='pw'>{_esc(t.get('angle', '')) or '—'}</td>"
                "</tr>"
                for t in _ia["targets"][:25])
            sections.append(("Initial Access Targets", _ia.get("count", len(_ia["targets"])),
                             note + _table(["tier", "host", "why", "suggested angle"], rows), False))
    except Exception:
        log.warning("could not load initial-access ranking", exc_info=True)

    # Subdomains (with associated IPs, inferred category, source). Category = the
    # subdomain categorizer's inferred role + pentest priority, computed from the host
    # name; rows are ranked high-priority first so the juicy targets surface at the top.
    if subs:
        _PRANK = {"high": 0, "medium": 1, "low": 2}
        _PCOL = {"high": "var(--sev-high)", "medium": "var(--sev-medium)", "low": "var(--sev-low)"}
        ordered = sorted(subs.items(), key=lambda kv: (_PRANK.get(infer_role(kv[0])[1], 1), kv[0]))
        srows = []
        for host, e in ordered:
            role, prio = infer_role(host)
            cat = (f"<span style='color:{_PCOL.get(prio, 'var(--muted)')}'>{_esc(prio)}</span>"
                   + (f" · {_esc(role)}" if role != "unknown" else ""))
            srows.append(
                f"<tr class='srow'><td>{_esc(host)}</td>"
                f"<td>{_esc(', '.join(sorted(e['ips'])) or '—')}</td>"
                f"<td>{cat}</td>"
                f"<td>{_esc(', '.join(sorted(e['sources'])))}</td></tr>")
        wc = f"<div class='dim' style='margin-bottom:6px'>wildcards: {_esc('   '.join(a['wildcards']))}</div>" if a["wildcards"] else ""
        sub_body = wc + _table(["subdomain", "ip(s)", "category", "source"], "".join(srows))
    else:
        sub_body = "<div class='empty'>No subdomains resolved to an IP.</div>"
    sections.append(("Subdomains", len(subs), sub_body, True))

    # Manually added targets — hosts/IPs the operator dropped in directly (not
    # discovered by a check). Shown verbatim so the report reflects the full scope.
    mt = a.get("manual_targets") or {}
    if mt.get("hosts") or mt.get("ips"):
        parts = ["<div class='dim' style='margin-bottom:8px'>Hosts &amp; IPs added to the "
                 "engagement by the operator (seeded into the Active funnel).</div>"]
        if mt.get("hosts"):
            parts.append(f"<div class='dim'>Hosts ({len(mt['hosts'])})</div>" + _chip_grid(mt["hosts"]))
        if mt.get("ips"):
            parts.append(f"<div class='dim' style='margin-top:8px'>IPs ({len(mt['ips'])})</div>"
                         + _chip_grid(mt["ips"]))
        sections.append(("Manually Added Targets", len(mt.get("hosts", [])) + len(mt.get("ips", [])),
                         "".join(parts), False))

    # Co-hosted (reverse-IP) — share an IP with the target; often unrelated.
    if a["cohosted"]:
        caveat = ("<div class='dim' style='margin-bottom:8px'>⚠ These share an IP with the target via reverse-IP. "
                  "On a CDN or shared host they are usually unrelated co-tenants — confirm against the ASN / WHOIS "
                  "owner before treating any as related infrastructure.</div>")
        sections.append(("Co-hosted (reverse-IP)", len(a["cohosted"]), caveat + _chip_grid(a["cohosted"]), False))

    # DNS records — grouped by record type, TXT records annotated with service ID.
    if a["dns"]:
        dns_n, dns_html = _dns_records_html(a["dns"])
        sections.append(("DNS Records", dns_n, dns_html, False))

    # DNS Map — visual graph (domain → subdomains → IPs, + NS/MX) from collected data
    dns_map, dns_map_n = _dns_map_svg(a)
    if dns_map:
        legend = ("<div class='dim' style='margin-bottom:8px'>"
                  "Domain → records (DNS / MX / Host) → hosts (NS grey · MX blue · A green) → "
                  "IPs grouped by ASN/provider. Lines to a shared IP reveal co-hosting; "
                  "PTR names float on the host→IP links.</div>")
        sections.append(("DNS Map", dns_map_n, legend + dns_map, True))

    # WHOIS
    if a["whois"]:
        parts = []
        for tgt, p in a["whois"].items():
            rrows = "".join(f"<tr class='srow'><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in p.items())
            parts.append(f"<h3>{_esc(tgt)}</h3>" + _table(["field", "value"], rrows))
        sections.append(("WHOIS", len(a["whois"]), "".join(parts), False))

    # ASN / netblocks
    if a["asn"]:
        body = "".join(
            f"<div class='block srow'><div class='dim'>IP: {_esc(x['ip'])}</div>"
            f"<pre class='dim' style='white-space:pre-wrap;margin:4px 0 0'>{_esc(x['raw'])}</pre></div>"
            for x in a["asn"])
        sections.append(("ASN / Netblocks", len(a["asn"]), body, False))

    # Open Ports
    sections.append(("Open Ports", len(ports),
        _table(["host", "port", "banner"], "".join(
            f"<tr class='srow'><td>{_esc(p['target'])}</td><td>{_esc(p['port'])}</td><td>{_esc(p['banner'] or '—')}</td></tr>"
            for p in ports)) if ports else "<div class='empty'>No open ports recorded.</div>", True))

    # Web Services — folded by fingerprint when REPORT_DEDUPE, else the classic flat table.
    if REPORT_DEDUPE and web:
        web_body, web_count = _web_grouped_body(web)
    else:
        web_body = (_table(["url", "status", "title", "tech"], "".join(
            f"<tr class='srow'><td>{_esc(w['url'])}</td><td>{_esc(w['status'])}</td><td>{_esc(w['title'])}</td><td>{_esc(w['tech'])}</td></tr>"
            for w in web)) if web else "<div class='empty'>No web services probed.</div>")
        web_count = len(web)
    sections.append(("Web Services", web_count, web_body, True))

    # Screenshots (gowitness visual recon) — embed the captured PNGs as a grid.
    # Served same-origin from /api/osint/screenshot/<eng>/<file>; the section is open
    # by default so images are loaded before "Save as PDF" rasterises the page.
    if shots:
        cards = []
        for s in shots:
            fn = s.get("file", "")
            if not fn:
                continue
            src = f"/api/osint/screenshot/{_esc(eng_id)}/{_esc(fn)}"
            try:
                cap = screenshot_svc._url_from_name(fn) or fn
            except Exception:
                cap = fn
            cards.append(
                "<figure style='margin:0;border:1px solid var(--border);border-radius:6px;overflow:hidden;background:var(--surface)'>"
                f"<a href='{src}' target='_blank' rel='noreferrer'>"
                f"<img src='{src}' alt='{_esc(cap)}' style='width:100%;height:auto;display:block;border-bottom:1px solid var(--border)'></a>"
                f"<figcaption class='dim' style='padding:6px 8px;word-break:break-all'>{_esc(cap)}</figcaption>"
                "</figure>"
            )
        if cards:
            grid = ("<div style='display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px'>"
                    + "".join(cards) + "</div>")
            sections.append(("Screenshots", len(cards), grid, True))

    # Nuclei findings (vulnerabilities / misconfigurations) — severity-coloured
    if a["nuclei"]:
        sev_color = {"critical": "var(--sev-critical)", "high": "var(--sev-high)", "medium": "var(--sev-medium)",
                     "low": "var(--sev-low)", "info": "var(--sev-info)"}
        sev_counts: dict[str, int] = {}
        for f in a["nuclei"]:
            sev_counts[f.get("severity", "info")] = sev_counts.get(f.get("severity", "info"), 0) + 1
        summary = " · ".join(f"{n} {s}" for s, n in sorted(sev_counts.items(), key=lambda kv: kv[0]))
        if REPORT_DEDUPE:
            nuc_body, nuc_count = _nuclei_grouped_body(a["nuclei"], sev_color, summary)
        else:
            rows = "".join(
                f"<tr class='srow'>"
                f"<td><span style='color:{sev_color.get(f.get('severity'), 'var(--muted)')};font-weight:600;text-transform:uppercase'>{_esc(f.get('severity', ''))}</span></td>"
                f"<td>{_esc(f.get('name', ''))}</td>"
                f"<td style='word-break:break-all'>{_esc(f.get('matched_at', ''))}</td>"
                f"<td>{_esc(', '.join(f.get('tags') or []))}</td></tr>"
                for f in a["nuclei"])
            note = f"<div class='dim' style='margin-bottom:6px'>{summary}</div>"
            nuc_body = note + _table(["severity", "finding", "url", "tags"], rows)
            nuc_count = len(a["nuclei"])
        sections.append(("Vulnerability Findings (Nuclei)", nuc_count, nuc_body, True))

    # CVE correlation — real CVE lookups for fingerprinted product/version
    if a.get("cves"):
        note = ("<div class='dim' style='margin-bottom:6px'>Real CVE lookup for the "
                "fingerprinted product/version (NVD / Exploit-DB) — validate applicability.</div>")
        if REPORT_DEDUPE:
            sev_color = {"critical": "var(--sev-critical)", "high": "var(--sev-high)", "medium": "var(--sev-medium)",
                         "low": "var(--sev-low)", "info": "var(--sev-info)"}
            cve_body, cve_count = _cve_grouped_body(a["cves"], sev_color)
            body = note + cve_body
        else:
            rows = "".join(
                f"<tr class='srow'>"
                f"<td>{_esc(p.get('product', ''))} {_esc(str(p.get('version', '')))}</td>"
                f"<td>{_cve_id_link(c.get('cve_id') or '')}</td>"
                f"<td>{_esc(str(c.get('cvss')) if c.get('cvss') is not None else '')}"
                f"{' · KEV' if c.get('kev') else ''}</td>"
                f"<td style='word-break:break-word'>{_esc((c.get('summary') or '')[:160])}</td></tr>"
                for p in a["cves"] for c in (p.get("cves") or [])[:10])
            cve_count = sum(len(p.get("cves") or []) for p in a["cves"])
            body = note + _table(["product", "cve", "cvss", "summary"], rows)
        sections.append(("CVE Correlation", cve_count, body, True))

    # Surus / Offensive Scan — the loud pass's own findings (nuclei vulns, CVEs, exposed
    # paths), sourced from the findings-bridge so both Surus paths render identically.
    _surus_n, _surus_body = _surus_section_html(eng_id)
    if _surus_n:
        sections.append(("Surus / Offensive Scan", _surus_n, _surus_body, True))

    # Common Paths
    if a["paths"]:
        sections.append(("Common Paths", len(a["paths"]),
            _table(["host", "path", "status"], "".join(
                f"<tr class='srow'><td>{_esc(p['target'])}</td><td>{_esc(p['path'])}</td><td>{_esc(p['status'])}</td></tr>"
                for p in a["paths"])), False))

    # Domain Registration (RDAP) — registrant/owner, registrar, dates
    rd = a.get("rdap") or {}
    if rd.get("found"):
        reg = rd.get("registrant") or {}
        ev = rd.get("events") or {}
        rows = []
        def _row(k, v):
            return f"<tr class='srow'><td style='white-space:nowrap'>{_esc(k)}</td><td>{_esc(v)}</td></tr>" if v else ""
        rows.append(_row("Registrant", reg.get("name") or reg.get("org") or "(redacted)"))
        rows.append(_row("Organization", reg.get("org")))
        rows.append(_row("Registrant email", reg.get("email")))
        rows.append(_row("Registrar", rd.get("registrar")))
        rows.append(_row("Registered", ev.get("registration")))
        rows.append(_row("Updated", ev.get("last changed") or ev.get("last update of rdap database")))
        rows.append(_row("Expires", ev.get("expiration")))
        rows.append(_row("Nameservers", ", ".join(rd.get("nameservers") or [])))
        rows.append(_row("Status", ", ".join(rd.get("statuses") or [])))
        body = _table(["field", "value"], "".join(r for r in rows if r))
        if rd.get("emails"):
            body += "<div class='dim' style='margin-top:8px'>Contact emails (RDAP):</div>" + _chip_grid(rd["emails"])
        sections.append(("Domain Registration (RDAP)", 1, body, True))

    # Reverse-WHOIS — other domains sharing the registrant (org footprint)
    if a.get("related_domains"):
        note = ("<div class='dim' style='margin-bottom:6px'>Domains sharing the target's "
                "registrant (email/org) per WhoisXML reverse-WHOIS — the organisation's wider "
                "domain footprint.</div>")
        sections.append(("Related Domains (Reverse-WHOIS)", len(a["related_domains"]),
                         note + _chip_grid(a["related_domains"]), False))

    # People / Org Contacts (SEC + ARIN + LinkedIn/Bing + Hunter.io)
    if a.get("people"):
        sections.append(("People / Org Contacts", len(a["people"]),
                         _people_table_html(a["people"]), True))

    # Emails
    sections.append(("Emails", len(a["emails"]),
        _chip_grid(a["emails"]) if a["emails"] else "<div class='empty'>No emails harvested.</div>", True))

    # Breached credentials (opt-in: discovered emails checked against Dehashed/HIBP)
    if a.get("breach_creds"):
        b_n, b_html = _breach_table_html(a["breach_creds"], redact=redact)
        if b_n:
            sections.append(("Breached Credentials", b_n, b_html, True))

    # Social / contact links
    if a["social"]:
        sections.append(("Social / Contact Links", len(a["social"]), _chip_grid(a["social"]), False))

    # Generators / tech
    if a["generators"]:
        sections.append(("Generators / Tech", len(a["generators"]), _chip_grid(a["generators"]), False))

    # AI-Recon: tech stack
    if a.get("tech_stack"):
        sections.append(("Tech Stack (AI-Recon)", len(a["tech_stack"]), _chip_grid(a["tech_stack"]), False))

    # AI-Recon: credential references
    if a.get("ai_recon_creds"):
        note = ("<div class='dim' style='margin-bottom:8px'>References to leaked credentials "
                "found via AI-driven web search. Verify before use.</div>")
        sections.append(("Credential References (AI-Recon)", len(a["ai_recon_creds"]),
                         note + _ai_recon_table(a["ai_recon_creds"], redact=redact), True))

    # AI-Recon: infrastructure findings
    if a.get("ai_recon_infra"):
        note = ("<div class='dim' style='margin-bottom:8px'>Infrastructure discovered "
                "via AI-driven web search.</div>")
        sections.append(("Infrastructure (AI-Recon)", len(a["ai_recon_infra"]),
                         note + _ai_recon_table(a["ai_recon_infra"], redact=redact), False))

    # Wayback URLs
    if a["wayback"]["urls"]:
        parts = []
        if a["wayback"]["sensitive"]:
            parts.append("<div class='dim'>⚠ sensitive paths:</div>")
            parts.append("<div class='sdgrid' style='margin-bottom:8px'>" + "".join(
                f"<span class='srow sd' style='border-color:var(--red);color:var(--red)'>{_esc(u.get('url', ''))}</span>"
                for u in a["wayback"]["sensitive"][:300]) + "</div>")
        parts.append(_chip_grid(a["wayback"]["urls"][:600]))
        sections.append(("Historical URLs (Wayback + OTX)", len(a["wayback"]["urls"]), "".join(parts), False))

    # Mail auth (SPF/DMARC/DKIM)
    if a["mail"]:
        parts = []
        for m in a["mail"]:
            iss = "".join(f"<div class='dim'>⚠ {_esc(i)}</div>" for i in (m.get("issues") or []))
            parts.append(
                "<div class='block srow'>"
                f"<h3 style='margin-top:0'>{_esc(m.get('domain', ''))}</h3>"
                f"<div class='dim'>SPF: {_esc(m.get('spf') or '(none)')}</div>"
                f"<div class='dim'>DMARC: {('p=' + _esc(m.get('dmarc_policy'))) if m.get('dmarc_policy') else '(none)'}</div>"
                f"<div class='dim'>DKIM selectors: {len(m.get('dkim') or [])}</div>"
                f"<div class='dim'>MX: {_esc(', '.join(m.get('mx') or [])) or '(none)'}</div>"
                f"<div class='dim'>Spoofable: {('YES — ' + _esc(m.get('spoof_reason') or '')) if m.get('spoofable') else 'no'}</div>"
                f"{iss}</div>")
        sections.append(("Mail Auth (SPF/DMARC/DKIM)", len(a["mail"]), "".join(parts), False))

    # Exposed secrets (GitHub) — high-signal leaked creds/keys, surfaced open
    if a.get("github_secrets"):
        rows = "".join(
            "<div class='dim'><span style='color:var(--red);font-weight:700'>[" + _esc(s.get("detector", "?"))
            + "]</span> " + (f"<a href='{_safe_href(s.get('link'))}' target='_blank' rel='noopener'>"
                             f"{_esc(str(s.get('repo','')) + ' ' + str(s.get('file','')))}</a>"
                             if s.get("link") else _esc(str(s.get('repo', '')) + ' ' + str(s.get('file', ''))))
            + "</div>"
            for s in a["github_secrets"][:100])
        sections.append(("Exposed Secrets (GitHub)", len(a["github_secrets"]),
                         f"<div class='block srow'>{rows}</div>", True))

    # Microsoft 365 / Entra tenant
    msft = a.get("msft") or {}
    if msft.get("uses_m365"):
        rows = "".join(
            f"<div class='dim'>{_esc(k)}: {_esc(str(v))}</div>"
            for k, v in [("Federation", msft.get("federation") or msft.get("namespace_type")),
                         ("Tenant ID", msft.get("tenant_id")), ("Brand", msft.get("federation_brand")),
                         ("ADFS URL", msft.get("auth_url")), ("Cloud", msft.get("cloud"))] if v)
        sections.append(("Cloud Tenant (Microsoft 365)", 1,
                         f"<div class='block srow'>{rows}</div>", False))

    # Zone transfer (AXFR) — surfaced prominently when vulnerable
    zone = a.get("zone") or {}
    if zone.get("nameservers"):
        if zone.get("vulnerable"):
            zparts = ["<div class='leaked' style='color:var(--red);font-weight:600;margin-bottom:8px'>"
                      "⚠ VULNERABLE — a nameserver allowed a full zone transfer (AXFR), dumping the zone.</div>"]
            for t in zone.get("transfers", []):
                if t.get("ok"):
                    hosts = ", ".join(t.get("hosts") or [])
                    zparts.append(f"<div class='block srow'><h3 style='margin-top:0'>{_esc(t.get('ns',''))} — "
                                  f"{_esc(t.get('records', 0))} records</h3>"
                                  f"<div class='dim' style='word-break:break-all'>{_esc(hosts)}</div></div>")
            zbody = "".join(zparts)
        else:
            rows = "".join(f"<tr class='srow'><td>{_esc(t.get('ns',''))}</td><td>refused</td></tr>"
                           for t in zone.get("transfers", []))
            zbody = ("<div class='dim' style='margin-bottom:6px'>All nameservers refused AXFR (correct).</div>"
                     + _table(["nameserver", "AXFR"], rows))
        sections.append(("Zone Transfer (AXFR)", len(zone.get("nameservers", [])), zbody, bool(zone.get("vulnerable"))))

    # Lookalike / typosquat domains (dnstwist) — with full DNS records
    if a["lookalikes"]:
        rows = "".join(
            f"<tr class='srow'><td>{_esc(r.get('domain',''))}</td><td>{_esc(r.get('fuzzer',''))}</td>"
            f"<td>{_esc(', '.join(r.get('ips') or []) or '—')}</td>"
            f"<td>{_esc(', '.join(r.get('ns') or []) or '—')}</td>"
            f"<td class='pw'>{_esc(', '.join(r.get('mx') or []) or '—')}</td></tr>"
            for r in sorted(a["lookalikes"], key=lambda r: (r.get("domain") or "").lower()))
        mx_n = sum(1 for r in a["lookalikes"] if r.get("mx"))
        note = (f"<div class='dim' style='margin-bottom:6px'>Registered lookalike domains with their DNS records. "
                f"<b style='color:var(--yellow)'>{mx_n} have MX records</b> — mail-capable, so phishing-ready.</div>")
        sections.append(("Lookalike Domains", len(a["lookalikes"]),
                         note + _table(["domain", "technique", "ip(s)", "ns", "mx"], rows), False))
    elif "dnstwist" in a.get("uninstalled", ()):
        # Tool missing — show the section with a notice instead of hiding it silently, so
        # an empty section reads as "tool not installed", not "no squatting domains found".
        sections.append(("Lookalike Domains", 0, _not_installed_notice(
            "dnstwist", "Enumerates registered lookalike / typosquat domains (phishing surface).",
            "pip install dnstwist"), False))

    # Shodan
    if a["shodan"]:
        body = "".join(
            "<div class='block srow'>"
            f"<h3 style='margin-top:0'>{_esc(s.get('ip', ''))} — {_esc(s.get('org', ''))}</h3>"
            f"<div class='dim'>ports: {_esc(', '.join(str(p) for p in (s.get('ports') or [])))}</div>"
            + (f"<div class='dim'>CVEs: {_esc(', '.join((s.get('vulns') or [])[:30]))}</div>" if s.get("vulns") else "")
            + (f"<div class='dim'>hostnames: {_esc(', '.join(s.get('hostnames') or []))}</div>" if s.get("hostnames") else "")
            + "</div>"
            for s in a["shodan"])
        sections.append(("Shodan", len(a["shodan"]), body, False))

    # Censys
    if a["censys"]:
        def _censys_card(c: dict) -> str:
            asn = str(c.get("asn") or "")
            heading = _esc(c.get("ip", ""))
            if asn:
                heading += f" — AS{_esc(asn)} {_esc(c.get('as_name', ''))}".rstrip()
            parts = [f"<h3 style='margin-top:0'>{heading}</h3>"]
            if c.get("country"):
                parts.append(f"<div class='dim'>country: {_esc(c.get('country', ''))}</div>")
            svcs = [sv for sv in (c.get("services") or []) if sv]
            if svcs:
                # "443/https, 22/ssh" — port with service name where Censys gives one.
                labels = ", ".join(
                    (f"{sv.get('port', '')}/{sv.get('service')}" if sv.get("service")
                     else str(sv.get("port", ""))) for sv in svcs)
                parts.append(f"<div class='dim'>services: {_esc(labels)}</div>")
            return "<div class='block srow'>" + "".join(parts) + "</div>"
        body = "".join(_censys_card(c) for c in a["censys"])
        sections.append(("Censys", len(a["censys"]), body, False))

    # AbuseIPDB reputation
    if a["abuseipdb"]:
        def _ab_color(score: int) -> str:
            # Score-heat ramp (abuse 0-100), a separate scale from severity — use the
            # generic theme tokens (matches the app's scoreColor), not the --sev-* set.
            return "var(--red)" if score >= 50 else ("var(--orange)" if score >= 25 else "var(--muted)")
        body = "".join(
            "<div class='block srow'>"
            f"<h3 style='margin-top:0;color:{_ab_color(int(ab.get('abuse_score') or 0))}'>"
            f"{_esc(ab.get('ip', ''))} — abuse confidence {_esc(str(ab.get('abuse_score', 0)))}%</h3>"
            f"<div class='dim'>{_esc(str(ab.get('total_reports', 0)))} reports "
            f"from {_esc(str(ab.get('distinct_reporters', 0)))} sources</div>"
            + (f"<div class='dim'>usage: {_esc(ab.get('usage_type', ''))}</div>" if ab.get("usage_type") else "")
            + (f"<div class='dim'>ISP: {_esc(ab.get('isp', ''))} ({_esc(ab.get('country', ''))})</div>" if ab.get("isp") else "")
            + ("<div class='dim'>⚠ TOR exit node</div>" if ab.get("is_tor") else "")
            + (f"<div class='dim'>last reported: {_esc(ab.get('last_reported_at', ''))}</div>" if ab.get("last_reported_at") else "")
            + "</div>"
            for ab in a["abuseipdb"])
        sections.append(("AbuseIPDB Reputation", len(a["abuseipdb"]), body, False))

    # Open cloud storage (S3Scanner) — candidate buckets that exist, with their ACL exposure.
    s3_buckets = [b for bundle in a["s3scanner"] for b in (bundle.get("buckets") or [])]
    if s3_buckets:
        def _perm_color(perms: list[str]) -> str:
            if "public-write" in perms or "full-control" in perms:
                return "var(--sev-critical, #cc1b28)"   # world-writable / full control → critical
            if "public-read" in perms:
                return "var(--sev-high, #b45000)"   # world-readable → high
            if "auth-read" in perms:
                return "var(--sev-medium, #8a7000)"   # any-AWS-account → medium
            return "#7f8c8d"       # exists but locked down
        open_n = sum(1 for b in s3_buckets if b.get("open"))
        note = (f"<div class='dim' style='margin-bottom:6px'>Candidate buckets that exist. "
                f"<b style='color:var(--red)'>{open_n} are publicly exposed</b> "
                f"(world-readable/writable). <code>public-write</code>/<code>full-control</code> = "
                f"anyone can alter contents; <code>auth-read</code> = any AWS account.</div>")
        rows = "".join(
            "<tr>"
            f"<td><b style='color:{_perm_color(b.get('permissions') or [])}'>{_esc(b.get('name',''))}</b></td>"
            f"<td>{_esc((b.get('provider') or 'aws'))}</td>"
            f"<td>{_esc(b.get('region','') or '—')}</td>"
            f"<td class='pw'>{_esc(', '.join(b.get('permissions') or []) or 'locked')}</td>"
            "</tr>"
            for b in sorted(s3_buckets, key=lambda b: (not b.get("open"), b.get("name", ""))))
        sections.append(("Open Cloud Storage (S3Scanner)", len(s3_buckets),
                         note + _table(["bucket", "provider", "region", "exposure"], rows), False))
    elif "s3scanner" in a.get("uninstalled", ()):
        sections.append(("Open Cloud Storage (S3Scanner)", 0, _not_installed_notice(
            "s3scanner", "Discovers public/exposed cloud storage buckets (S3 & compatible).",
            "go install github.com/sa7mon/s3scanner@latest"), False))

    # Multi-cloud asset exposure (cloud-enum) — AWS/Azure/GCP storage, apps, vaults.
    ce_finds = [f for bundle in a["cloud_enum"] for f in (bundle.get("findings") or [])]
    if ce_finds:
        def _ce_color(f: dict) -> str:
            return "var(--sev-critical, #cc1b28)" if f.get("access") == "public" else "#7f8c8d"  # public→critical, else protected
        open_n = sum(1 for f in ce_finds if f.get("access") == "public")
        note = (f"<div class='dim' style='margin-bottom:6px'>Cloud assets found by name across "
                f"AWS, Azure &amp; GCP. <b style='color:var(--red)'>{open_n} are publicly accessible</b>. "
                f"<code>protected</code> = exists but access-controlled (still confirms ownership/footprint).</div>")
        rows = "".join(
            "<tr>"
            f"<td>{_esc((f.get('platform') or '').upper())}</td>"
            f"<td><b style='color:{_ce_color(f)}'>{_esc(f.get('access','') or '—')}</b></td>"
            f"<td>{_esc(f.get('type','') or '—')}</td>"
            f"<td class='pw'>{_esc(f.get('url',''))}</td>"
            "</tr>"
            for f in sorted(ce_finds, key=lambda f: (f.get("access") != "public", f.get("platform", ""))))
        sections.append(("Cloud Asset Exposure (cloud-enum)", len(ce_finds),
                         note + _table(["cloud", "access", "type", "resource"], rows), False))
    elif "cloud_enum" in a.get("uninstalled", ()):
        sections.append(("Cloud Asset Exposure (cloud-enum)", 0, _not_installed_notice(
            "cloud-enum", "Enumerates AWS, Azure & GCP assets (storage, apps, vaults) by name.",
            "apt install cloud-enum"), False))

    # Dark-web mentions
    if a["darkweb"]:
        body = "".join(
            f"<div class='block srow'><div>{_esc(it.get('title', ''))}</div><div class='dim'>{_esc(it.get('url', ''))}</div></div>"
            for it in a["darkweb"])
        sections.append(("Dark-Web Mentions", len(a["darkweb"]), body, False))

    # Phone
    if a["phone"]:
        body = "".join(
            f"<div class='block srow'><div class='dim'>{_esc(p.get('number', ''))} · {_esc(p.get('country', ''))} · {_esc(p.get('carrier', ''))} · {_esc(p.get('line_type', ''))}</div></div>"
            for p in a["phone"])
        sections.append(("Phone", len(a["phone"]), body, False))

    # Breach Results
    if breach_findings:
        bparts: list[str] = []
        for f in breach_findings:
            try:
                data = json.loads(f.get("data_json") or "{}")
            except (ValueError, TypeError):
                data = {}
            bparts.append(f"<h3>{_esc(f.get('title', ''))}</h3>")
            dh_rows = data.get("dehashed_results") or []
            hibp_rows = data.get("hibp_results") or []
            if dh_rows:
                bparts.append(f"<div class='dim'>Dehashed — {len(dh_rows)} entries</div>{_dehashed_table_html(dh_rows, redact=redact)}")
            if hibp_rows:
                bparts.append(f"<div class='dim' style='margin-top:8px'>Have I Been Pwned — {len(hibp_rows)} breaches</div>{_hibp_html(hibp_rows)}")
            if not dh_rows and not hibp_rows:
                bparts.append(f"<div class='block dim srow'>Dehashed total: {_esc(data.get('dehashed_total', 0))} · HIBP breaches: {_esc(data.get('hibp_breaches', 0))}</div>")
        bbody = "".join(bparts)
    else:
        bbody = "<div class='empty'>No breach findings recorded.</div>"
    sections.append(("Breach Results", len(breach_findings), bbody, True))

    # Commands — automated scan operations (audit-log style) + operator-run commands
    cmd_entries = scan_cmds + list(commands)
    if cmd_entries:
        cbody = "".join(_cmd_row(c, tz, hour, redact=redact) for c in cmd_entries)
    else:
        cbody = "<div class='empty'>No commands run.</div>"
    sections.append(("Commands", len(cmd_entries), cbody, True))

    # High-value dork findings verified by Claude Code (curated, to-verify list)
    if verified_findings:
        vbody, vcount = _dork_verified_body(verified_findings)
        sections.append(("High-Value Findings (Claude Code verified)", vcount, vbody, True))

    # Operator-logged dork findings (manually entered)
    if manual_dork_findings:
        mdbody, mdcount = _manual_dork_body(manual_dork_findings)
        sections.append(("Manually-Logged Dork Findings", mdcount, mdbody, True))

    # Google Dork Findings (saved from the Dorks tab)
    if dork_findings:
        dbody, dconf = _dork_findings_body(dork_findings)
        sections.append(("Google Dork Findings", dconf, dbody, True))

    # Manual Findings
    if manual_findings:
        mparts: list[str] = []
        for f in manual_findings:
            try:
                data = json.loads(f.get("data_json") or "{}")
            except (ValueError, TypeError):
                data = {}
            inner = f"<pre class='dim' style='white-space:pre-wrap'>{_esc(json.dumps(data, indent=2))}</pre>" if data else ""
            mparts.append(
                "<div class='block srow'>"
                f"<h3 style='margin-top:0'>{_esc(f.get('title', ''))} ({_esc(f.get('finding_type', ''))})</h3>"
                f"<div class='dim'>Source: {_esc(f.get('source', ''))} · Recorded: {_esc(f.get('created_at', ''))}</div>{inner}</div>")
        mbody = "".join(mparts)
    else:
        mbody = "<div class='empty'>No manual findings recorded.</div>"
    sections.append(("Manual Findings", len(manual_findings), mbody, True))

    # Raw Findings (collapsed)
    rparts: list[str] = []
    for r in runs:
        rparts.append(f"<h3>{_esc(r.get('target', ''))} — {_esc(r.get('mode', ''))} ({_esc(r.get('status', ''))})</h3>")
        rparts.append(f"<div class='dim'>Started: {_esc(r.get('started_at', ''))} · Finished: {_esc(r.get('finished_at', '') or 'n/a')}</div>")
        try:
            rfs = json.loads(r.get("findings_json") or "[]")
        except (ValueError, TypeError):
            rfs = []
        if rfs:
            rparts.append("<ul>")
            for rf in rfs:
                label = f"[{rf.get('source', '')}] {rf.get('check', '')}" if isinstance(rf, dict) else str(rf)
                if redact:
                    label = secrets_scan.redact_free_text(label)
                rparts.append(f"<li class='srow dim'>{_esc(label)}</li>")
            rparts.append("</ul>")
    sections.append(("Raw Findings", len(runs), "".join(rparts) if runs else "<div class='empty'>No scans recorded.</div>", False))

    # Section picker: when `include` is given (a set of _sec_id ids), keep only the selected
    # sections. Sections NOT in the catalogue are fail-open (always kept), so a newly-added
    # section never silently vanishes when the user picks a subset.
    if include is not None:
        _known = {_sec_id(lbl) for _grp, labels in _REPORT_SECTION_GROUPS for lbl in labels}
        sections = [s for s in sections if _sec_id(s[0]) not in _known or _sec_id(s[0]) in include]

    # Drop empty sections (count 0) — including "tool not installed" notices — so the
    # report carries only sections with real data. Done here, after every append, so the
    # TOC / filter chips / body all stay in sync from the one filtered list.
    if REPORT_HIDE_EMPTY:
        sections = [s for s in sections if s[1]]

    # ── Sticky table-of-contents rail (v2) — jump to any of the ~35 sections with
    #    live counts + a severity dot on the risk sections; scroll-spy highlights the
    #    current one. Fixed-position, so it doesn't disturb the centred column; it is
    #    hidden in print and collapses to the "☰ Contents" overlay on narrow screens. ──
    if REPORT_V2:
        _risk = ("Nuclei", "CVE", "Breach", "Zone Transfer", "Takeover", "Open Cloud", "Cloud Asset")
        h.append("<nav class='toc'><h4>Contents</h4>")
        for name, count, _b, _o in sections:
            dot = "crit" if (count and any(r in name for r in _risk)) else ""
            sid = _sec_id(name)
            h.append(f"<a href='#{sid}' data-target='{sid}'><span class='dot {dot}'></span>"
                     f"<span>{_esc(name)}</span><span class='tc'>{count}</span></a>")
        h.append("</nav>")

    # ── Search + filter toolbar (chips reflect the sections that exist) ──
    # v2: one slim sticky bar — search, a "Filter" toggle that reveals the chip row
    # (hidden by default so it isn't a 35-chip wall), Expand/Collapse all, the
    # Contents toggle (narrow screens) and Save-as-PDF. Classic: the original bar
    # with the chip row always shown and the separate floating PDF button.
    h.append("<div class='tools'><div class='searchbar'>")
    h.append("<input id='q' type='search' placeholder='Search everything — subdomains, IPs, ports, DNS, commands, breaches…'>")
    if REPORT_V2:
        h.append("<button class='tbtn' id='filterToggle'>Filter ▾</button>")
    h.append("<button class='tbtn' id='expand'>Expand all</button><button class='tbtn' id='collapse'>Collapse all</button>")
    if REPORT_V2:
        h.append("<button class='tbtn toc-toggle' id='tocToggle'>☰ Contents</button>")
        if not for_bundle:
            # Filename mirrors the bundle endpoint's Content-Disposition so the
            # fetch-blob download (see _REPORT_V2_SCRIPT) names the file identically.
            _dl_slug = re.sub(r"[^A-Za-z0-9_.-]", "_", (eng.get("name") or eng_id))[:40] or "report"
            h.append(f"<a class='tbtn' id='dlBtn' data-filename='hannibal_report_{_esc(_dl_slug)}.zip' "
                     f"href='/api/osint/report/bundle/{_esc(eng_id)}' "
                     "download title='Download this report as a self-contained .zip'>↓ Download</a>")
    h.append("</div><div class='fchips' id='fchips'>")
    for name, _c, _b, _o in sections:
        h.append(f"<span class='fchip' data-sec='{_esc(name)}'>{_esc(name)}</span>")
    h.append("</div></div>")

    # ── Emit sections. In v2 every section starts collapsed (overview-first: the
    #    tiles + TOC give the map, you open only what you want); classic keeps the
    #    per-section open/closed defaults. ──
    for name, count, body, open_ in sections:
        h.append(_sec(name, count, body, open_=(open_ and not REPORT_V2)))

    h.append(f"<div class='foot'>Authorized engagement use only · Crafted by {_BRAND}</div>")
    h.append("</div>")  # .wrap
    h.append(_REPORT_SCRIPT)
    if REPORT_V2:
        h.append(_REPORT_V2_SCRIPT)
    if want_print:
        h.append("<script>window.addEventListener('load',function(){ohOpenAll();setTimeout(function(){window.print();},350);});</script>")
    h.append(REPORT_HTML_CLOSE)
    page = "".join(h)

    # Final secrets pass. Layer 1 (cell/free-text masking above) already handled the
    # known credential cells and high-risk free-text; this Layer-2 patterns-only sweep
    # catches distinctive-shape keys/tokens still embedded anywhere in the assembled page.
    # Then splice the honest redaction banner in at its header placeholder.
    if redact:
        page, summ = secrets_scan.redact_html(page)
        masked_fields = _count_masked_cred_fields(a, breach_findings)
        page = page.replace(_REDACT_BANNER_MARK,
                            secrets_scan.redaction_banner(summ, masked_fields), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page


# ════════════════════════════════════════════════════════════════════════════
#  SURUS REPORT  —  standalone deliverable scoped to the loud offensive pass only
#  (Nuclei vulns, correlated CVEs, exposed paths). Same clean bronze palette as the
#  Executive report; distinct from the full Technical report, which folds Surus into
#  one of its ~35 sections. This one IS the Surus findings and nothing else.
# ════════════════════════════════════════════════════════════════════════════

# Compact self-contained chrome for the standalone Surus report — just the severity
# strip and a fixed Download-PDF toolbar. (We intentionally do NOT pull in _REPORT_V2_CSS
# here: that block's TOC/tools-bar selectors would be dead weight on this one-section doc.)
_SURUS_REPORT_CSS = """
.sevstrip{display:flex;gap:20px;flex-wrap:wrap;margin:14px 0 6px;align-items:baseline;
  padding:9px 0;border-top:1px solid var(--border);border-bottom:1px solid var(--border)}
.sevtile{display:inline-flex;gap:6px;align-items:baseline}
.sevtile .n{font-family:var(--mono);font-size:16px;font-weight:600}
.sevtile .l{font-size:10px;color:var(--muted);letter-spacing:.04em;text-transform:uppercase}
.sevtile.z{opacity:.32}
.sevtile.crit .n{color:var(--sev-critical)}.sevtile.high .n{color:var(--sev-high)}
.sevtile.med .n{color:var(--sev-medium)}.sevtile.low .n{color:var(--sev-low)}
.sevtile.clean .n{color:var(--green)}
.rtoolbar{position:fixed;top:16px;right:20px;display:flex;gap:8px;z-index:5}
.rtoolbar a{font-family:var(--mono);font-size:11px;cursor:pointer;padding:6px 12px;border-radius:5px;
  background:var(--surface);border:1px solid var(--purple);color:var(--purple-bright);text-decoration:none}
.rtoolbar a:hover{background:var(--purple);color:#fff}
h2 .sec-c{margin-left:8px;font-family:var(--mono);font-size:11px;color:var(--muted);
  background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:1px 9px}
@media print{.rtoolbar{display:none !important}}
"""


def _build_surus_report_html(eng: dict, theme: dict | None = None, want_print: bool = False,
                             tz: str = "UTC", hour: str = "24", redact: bool = True) -> str:
    """A focused HTML report of only the engagement's Surus findings. Reuses the shared
    report chrome + the bronze client-facing palette so it prints/PDFs cleanly."""
    eng_id = eng.get("id", "")
    items = _surus_findings(eng_id)
    count, body = _surus_section_html(eng_id, items)

    css = (_report_root_css(theme) + _REPORT_RULES + _SURUS_REPORT_CSS
           + _REPORT_THEME_CSS + _REPORT_PRINT_CSS)
    h: list[str] = [report_head_open(
        f"{_BRAND} — Surus Report — {_esc(eng.get('name', 'Engagement'))}", css)]
    # Fixed Download-PDF action (hidden in print) — matches the other deliverables.
    h.append(f"<div class='rtoolbar'><a href='/api/surus/report/{_esc(eng_id)}?fmt=pdf' "
             "title='Download this Surus report as a PDF'>↓ Download PDF</a></div>")
    h.append("<div class='wrap'>")
    h.append(f"<div class='brand'>{_BRAND}</div>")
    h.append(f"<h1>Surus Report — {_esc(eng.get('name', 'Engagement'))}</h1>")
    h.append(f"<div class='meta'>Generated: {_esc(fmt_ts(_now(), tz, hour))} by {_BRAND}</div>")
    h.append(f"<div class='meta'>Engagement ID: {_esc(eng_id)}</div>")
    # Targets actually assessed (distinct finding hosts), so the report states its own scope.
    _hosts = sorted({(f.get("asset") or "").strip() for f in items if f.get("asset")})
    if _hosts:
        h.append(f"<div class='meta'>Targets assessed: {_esc(', '.join(_hosts))}</div>")
    h.append("<div class='meta'>Scope: the overt offensive scan (Surus) — content discovery, "
             "web-vuln templates, and CVE correlation against in-scope targets.</div>")
    # Placeholder for the redaction banner — filled in (or emptied) after the final sweep.
    h.append(_REDACT_BANNER_MARK)

    # Severity roll-up tiles (mirrors the Technical report's strip).
    sev_counts: dict[str, int] = {}
    for f in items:
        s = (f.get("severity") or "info").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1
    h.append("<div class='sevstrip'>")
    for cls, key, lab in [("crit", "critical", "Critical"), ("high", "high", "High"),
                          ("med", "medium", "Medium"), ("low", "low", "Low")]:
        n = sev_counts.get(key, 0)
        z = " z" if not n else ""
        h.append(f"<span class='sevtile {cls}{z}'><span class='n'>{n}</span>"
                 f"<span class='l'>{lab}</span></span>")
    if not count:
        h.append("<span class='sevtile clean'><span class='n'>0</span><span class='l'>Findings</span></span>")
    h.append("</div>")

    if count:
        h.append(f"<h2>Surus / Offensive Scan <span class='sec-c'>{count}</span></h2>")
        h.append(f"<div class='block'>{body}</div>")
    else:
        h.append("<div class='empty' style='margin-top:24px'>No Surus findings yet — launch a "
                 "Surus run against an in-scope target, then refresh the findings store.</div>")

    # Commands run — every tool invocation the Surus pass recorded to the audit trail
    # (agent_name 'surus'), in execution order, so the report shows exactly what was run.
    cmd_rows = _surus_commands(eng_id)
    if cmd_rows:
        crows = "".join(
            "<tr class='srow'>"
            f"<td style='white-space:nowrap'>{_esc(fmt_ts(c['timestamp'], tz, hour))}</td>"
            f"<td style='font-family:var(--mono);word-break:break-all'>{_esc(c['command'])}</td>"
            f"<td style='word-break:break-all'>{_esc(c['target'] or '')}</td></tr>"
            for c in cmd_rows)
        h.append(f"<h2>Commands Run <span class='sec-c'>{len(cmd_rows)}</span></h2>")
        h.append("<div class='block'>"
                 "<div class='dim' style='margin-bottom:8px'>Every command the Surus pass "
                 "executed against in-scope targets, in run order.</div>"
                 + _table(["time", "command", "target"], crows) + "</div>")

    h.append(f"<div class='foot'>Authorized engagement use only · Crafted by {_BRAND}</div>")
    h.append("</div>")  # .wrap
    if want_print:
        h.append("<script>window.addEventListener('load',function(){"
                 "setTimeout(function(){window.print();},250);});</script>")
    h.append(REPORT_HTML_CLOSE)
    page = "".join(h)
    # Final secrets sweep — mirror the technical/exec deliverables so a token in a Surus finding
    # endpoint/title can't leave the box in a shareable report. Default-on; /api/surus/report
    # exposes redact=0 as the operator opt-out. Splice the honest banner at its placeholder
    # (no known credential cells in a Surus report, so masked_fields=0).
    if redact:
        page, summ = secrets_scan.redact_html(page)
        page = page.replace(_REDACT_BANNER_MARK,
                            secrets_scan.redaction_banner(summ, 0), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page


# ════════════════════════════════════════════════════════════════════════════
#  EXECUTIVE REPORT  —  clean, paginated, client-facing deliverable
#  (title page → TOC → Executive Summary → Scope/Methodology → numbered data
#   sections → appendices). Same bronze Hannibal palette as the interactive
#   report, but laid out as a print/PDF-first document modelled on the
#   ReportTemp template. Distinct from _build_report_html (the operator tool view).
# ════════════════════════════════════════════════════════════════════════════

# Layered on top of _report_root_css + _REPORT_THEME_CSS (bronze :root). Document
# layout — Segoe-style sans body, navy→bronze headings, caption tables, callouts.
