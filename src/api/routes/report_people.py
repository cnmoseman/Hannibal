"""People / breach / credential render helpers for the OSINT report — extracted
verbatim from report_full.py (stage 5c of its decomposition).

Hash-type identification (_identify_hash), the Dehashed and HIBP credential tables
(_dehashed_table_html / _hibp_html), the AI-recon table and people-breakdown bars
(_ai_recon_table / _people_breakdown_html and their _role_tier/_count_by/_people_bars
helpers), and the people / breach-credential tables (_people_table_html /
_breach_table_html / _count_masked_cred_fields). Depend on _esc (report_common),
_table (report_blocks), and secrets_scan for redaction. The _dedupe_* aggregation
utilities stay in report_full (they feed _aggregate_findings, not rendering).

report_full.py imports these back and re-exports them, so existing
`from ...report_full import _identify_hash` (exec_report) keeps working.
"""
from __future__ import annotations

import json
import re

from src import secrets_scan
from src.api.routes.report_blocks import _table
from src.api.routes.report_common import _esc, flatten_breach_creds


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
        f"{_people_bars(by_role, total, 'var(--bronze)')}</div>"
        f"<div><div class='dim' style='margin-bottom:4px'>By source</div>"
        f"{_people_bars(by_source, total, 'var(--blue)')}</div></div>")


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

