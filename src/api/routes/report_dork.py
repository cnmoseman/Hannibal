"""Google-dork findings renderers for the OSINT report — extracted verbatim from
report_full.py (stage 5 of its decomposition).

Renders the three dork surfaces as report bodies: automated saved-dork runs
(_dork_findings_body), operator-logged manual findings (_manual_dork_entries /
_manual_dork_body), and verified dork findings (_dork_verified_body). Depends only
on _esc/_safe_href (report_common) and _table/_SEV_RANK (report_blocks); no state,
no I/O.

report_full.py imports these back and re-exports them, so existing
`from ...report_full import _manual_dork_entries` (exec_report) keeps working.
"""
from __future__ import annotations

import json

from src.api.routes.report_blocks import _SEV_RANK, _table
from src.api.routes.report_common import _esc, _safe_href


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
