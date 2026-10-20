"""Recon Report (Recon Engine P3c).

A standalone, client-facing report for a recon engagement, composed of the active-recon funnel
summary, the owner-attribution candidates surfaced for scope review, and the engagement's passive
OSINT. Note the scoping is not uniform: the funnel and the attribution block are recon-only (nothing
but a recon run writes a funnel or mode='attribution' rows), but the recon passive seed deliberately
writes STANDARD mode='passive' osint_runs rows (ADR R7 — indistinguishable from a manual passive
sweep, so a re-seed and the manual OSINT view read them identically), so the Passive OSINT section
reflects the engagement's passive OSINT as a whole — the seed plus any hand-run passive sweeps — not
the seed in isolation. The report itself is still gated on a recon run existing (kind='recon', ADR
R7 — recon runs share
the autopilot_runs table but must NOT render through the offensive autopilot report, and this route
must not become a backdoor OSINT report for a non-recon engagement). Mirrors autopilot_report.py
(ADR 0005): a pure builder + a thin route, reusing the shared report CSS + leaf helpers and the
existing funnel (_active_recon_html) and passive (_aggregate_findings) renderers. The only new
rendering is the attribution-candidates block — nothing else reads mode='attribution' for a report.

The builder takes already-assembled data (funnel section, attribution events, passive aggregate), so
it is pure — no DB, no funnel load — and unit-testable; the route does the DB reads through small
helpers the tests monkeypatch.
"""
from __future__ import annotations

import json
import logging

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse

from src import secrets_scan
# The Recon Report route is registered on recon.py's shared /api/recon router — one router per
# prefix (the unique-prefix rule; see project_router_prefix_gotcha). Importing `router` here and
# decorating /report onto it is what attaches the route to the app; this module defines no router
# of its own. The pure builder + DB helpers below stay here (the route + tests reference them as
# module globals), so the monkeypatch seams are unchanged.
from src.api.routes.recon import router
from src.api.routes.report_blocks import _chip_grid, _sec, _table
from src.api.routes.report_common import _BRAND, _esc, _now, report_head_open
from src.api.routes.report_full import (
    _REDACT_BANNER_MARK,
    _REPORT_PRINT_CSS,
    _REPORT_RULES,
    _aggregate_findings,
    _report_root_css,
)
from src.api.routes.report_sections import _active_recon_html
from src.database import get_conn
from src.osint.attribution_model import NEEDS_REVIEW, NO_MATCH, VERIFIED
from src.recon.runs import get_recon_runs

log = logging.getLogger(__name__)

# Attribution verdict → label + colour (a verdict, NOT a severity, so it doesn't use _SEV_COLOR).
_VERDICT_LABEL = {VERIFIED: "Verified owned", NEEDS_REVIEW: "Needs review", NO_MATCH: "No match"}
_VERDICT_COLOR = {VERIFIED: "var(--green)", NEEDS_REVIEW: "var(--yellow)", NO_MATCH: "var(--muted)"}


def _num_score(score: object) -> int | float | None:
    """A candidate's score as a real number, or None when it isn't one. Excludes bool explicitly: a
    bool is an int subclass, so a stray True/False would otherwise pass an (int, float) check and
    render as 'True' (sorting as 1) — 'numeric only' must mean numeric only."""
    return score if isinstance(score, (int, float)) and not isinstance(score, bool) else None


def _fmt_score(score: object) -> str:
    """The score cell's text: the number, or an em-dash when there's no numeric score."""
    n = _num_score(score)
    return str(n) if n is not None else "—"


def _asn_num(asn: object) -> int:
    """An ASN's numeric value for sorting (AS64500 / '64500' / 64500 -> 64500). Non-numeric values
    sort last via a large sentinel, so a malformed row never breaks the table order."""
    try:
        return int(str(asn).upper().removeprefix("AS").strip())
    except (ValueError, AttributeError):
        return 2**32


def _attribution_html(events: list[dict]) -> tuple[int, str]:
    """(count, html) for the Owner Attribution section: the sibling owned-domain candidates and the
    owner-registered ASNs the attribution phase surfaced. Candidates are deduped by domain (a later
    verdict — e.g. an AI update emitted after the deterministic one — wins) and sorted by score;
    ASNs are deduped by number. Returns (0, '') when nothing surfaced so the caller drops the
    section. These are CANDIDATES for operator review and scope expansion, never auto-scoped (ADR
    R5) — the lede says so."""
    cands: dict[str, dict] = {}
    asns: dict[str, dict] = {}
    for ev in events:
        et = ev.get("type")
        if et == "candidate" and ev.get("domain"):
            cands[ev["domain"]] = ev
        elif et == "asn_candidate" and ev.get("asn"):
            asns[str(ev["asn"])] = ev
    if not cands and not asns:
        return 0, ""

    parts: list[str] = [
        ("<p class='dim'>Candidates the attribution engine surfaced from the target — sibling "
         "owned-domains and owner-registered ASNs. These are for operator review and scope "
         "expansion; they are NOT automatically in scope.</p>")]

    if cands:
        ordered = sorted(
            cands.values(),
            key=lambda c: s if (s := _num_score(c.get("score"))) is not None else -1,
            reverse=True)
        rows = "".join(
            f"<tr><td style='font-family:var(--mono)'>{_esc(c.get('domain'))}</td>"
            f"<td style='color:{_VERDICT_COLOR.get(c.get('verdict'), 'var(--muted)')}'>"
            f"{_esc(_VERDICT_LABEL.get(c.get('verdict'), c.get('verdict') or '—'))}</td>"
            f"<td>{_fmt_score(c.get('score'))}</td></tr>"
            for c in ordered)
        parts.append(f"<h3>Owned-domain candidates ({len(cands)})</h3>")
        parts.append(_table(["Domain", "Verdict", "Score"], rows))

    if asns:
        # Strong matches first, then by ASN NUMBER (numeric, so AS900 sorts before AS64500 — a
        # lexicographic sort would put '64500' before '900'); keeps the table stable/prioritized like
        # the score-sorted candidate table above (not run-arrival order).
        ordered_asns = sorted(
            asns.values(),
            key=lambda a: (0 if a.get("match_quality") == "strong" else 1, _asn_num(a.get("asn"))))
        arows = "".join(
            f"<tr><td style='font-family:var(--mono)'>AS{_esc(str(a.get('asn')))}</td>"
            f"<td>{_esc(a.get('as_name') or a.get('descr') or '—')}</td>"
            f"<td>{_esc(a.get('match_quality') or '—')}</td>"
            f"<td>{_esc(a.get('pivot_term') or '—')}</td></tr>"
            for a in ordered_asns)
        parts.append(f"<h3>Owner-registered ASNs ({len(asns)})</h3>")
        parts.append(_table(["ASN", "Name", "Match", "Pivot term"], arows))

    return len(cands) + len(asns), "".join(parts)


def _passive_html(agg: dict) -> tuple[int, str]:
    """(count, html) for the Passive OSINT section: the resolved subdomains and emails from the
    engagement's passive OSINT (the recon seed writes standard mode='passive' rows, so this aggregates
    the seed plus any hand-run passive sweeps) — the passive output that isn't already covered by the
    funnel summary (which owns the active hosts/ports/web). Subdomains are filtered to those that
    RESOLVED to an IP, matching the full report's IP-centric filter. Returns (0, '') when none."""
    subs = {h: e for h, e in (agg.get("subs") or {}).items() if e.get("ips")}
    emails = agg.get("emails") or []
    if not subs and not emails:
        return 0, ""

    parts: list[str] = []
    if subs:
        rows = "".join(
            f"<tr><td style='font-family:var(--mono)'>{_esc(h)}</td>"
            f"<td>{_esc(', '.join(sorted(e.get('ips') or [])))}</td></tr>"
            for h, e in sorted(subs.items()))
        parts.append(f"<h3>Subdomains ({len(subs)})</h3>")
        parts.append(_table(["Host", "Resolves to"], rows))
    if emails:
        parts.append(f"<h3>Emails ({len(emails)})</h3>")
        parts.append(_chip_grid(emails))
    return len(subs) + len(emails), "".join(parts)


def _runs_html(runs: list[dict]) -> str:
    """A table of the engagement's recon runs (newest first), one row each. The report's Passive /
    Attribution / funnel sections aggregate OSINT across ALL of an engagement's recon runs, so the
    header lists every run that contributed — not just the latest, which would misattribute older
    runs' findings to the most recent run."""
    rows = "".join(
        f"<tr><td style='font-family:var(--mono)'>{_esc(r.get('target'))}</td>"
        f"<td>{_esc(r.get('autonomy'))}</td><td>{_esc(r.get('status'))}</td>"
        f"<td>{_esc(r.get('started_at'))}</td><td>{_esc(r.get('finished_at') or '—')}</td></tr>"
        for r in runs)
    return _table(["Target", "Autonomy", "Status", "Started", "Finished"], rows)


def recon_report_html(eng: dict, runs: list[dict], *, active_recon: tuple[int, str],
                      attribution_events: list[dict], passive_agg: dict,
                      theme: dict | None = None, redact: bool = True) -> str:
    """Pure builder: render a recon engagement's runs + funnel + attribution + passive OSINT into a
    standalone HTML report. All data is passed in (the funnel section as an (count, html) pair from
    _active_recon_html; `runs` = the engagement's recon runs newest-first), so this never touches the
    DB and is unit-testable.

    Reuses the full report's CSS/leaf chrome. ``redact`` (default on) runs the assembled page through
    the shared secrets sweep before it leaves the box and splices the honest redaction banner; pass
    redact=False for the raw operator view. Empty sections (count 0) are dropped."""
    eng_name = eng.get("name") or eng.get("id") or "Engagement"
    css = _report_root_css(theme) + _REPORT_RULES + _REPORT_PRINT_CSS

    h: list[str] = [report_head_open(f"{_BRAND} — Recon Report — {_esc(eng_name)}", css)]
    h.append("<div class='wrap'>")
    h.append(f"<div class='brand'>{_BRAND}</div>")
    h.append(f"<h1>Recon Report — {_esc(eng_name)}</h1>")
    h.append(f"<div class='meta'>Generated: {_esc(_now())} by {_BRAND}</div>")
    h.append(f"<div class='meta'>Engagement ID: {_esc(eng.get('id', ''))}</div>")
    # Placeholder for the redaction banner — filled (or emptied) after the final secrets sweep.
    h.append(_REDACT_BANNER_MARK)

    ar_count, ar_html = active_recon
    at_count, at_html = _attribution_html(attribution_events)
    pv_count, pv_html = _passive_html(passive_agg)

    # Section tuples (name, count, body, open_); the runs card always renders, the rest only when
    # they carry data so an empty recon run doesn't show empty disclosures.
    secs: list[tuple[str, int, str, bool]] = [
        ("Recon Runs", len(runs), _runs_html(runs), True)]
    if ar_count:
        secs.append(("Active Recon", ar_count, ar_html, True))
    if at_count:
        secs.append(("Owner Attribution", at_count, at_html, True))
    if pv_count:
        secs.append(("Passive OSINT", pv_count, pv_html, True))
    for name, count, body, open_ in secs:
        h.append(_sec(name, count, body, open_))

    h.append("</div>")
    page = "".join(h)

    if redact:
        page, summ = secrets_scan.redact_html(page)
        page = page.replace(_REDACT_BANNER_MARK, secrets_scan.redaction_banner(summ, 0), 1)
    else:
        page = page.replace(_REDACT_BANNER_MARK, "", 1)
    return page


def _load_engagement(engagement_id: str) -> dict | None:
    """The engagements row as a dict (or None). Blocking sqlite."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    return dict(row) if row else None


def _load_recon_osint_runs(engagement_id: str, mode: str) -> list[dict]:
    """The engagement's osint_runs rows for one recon phase mode ('passive' | 'attribution'),
    newest first. Blocking sqlite."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM osint_runs WHERE engagement_id=? AND mode=? ORDER BY started_at DESC",
            (engagement_id, mode)).fetchall()
    return [dict(r) for r in rows]


@router.get("/report/{engagement_id}", response_class=HTMLResponse)
def recon_report(engagement_id: str, request: Request) -> HTMLResponse:
    """Render the Recon Report for an engagement.

    Scoped to recon: a recon run (kind='recon') must exist for the engagement, else 404 — so this
    route renders only recon engagements and never doubles as an OSINT report backdoor. Secrets
    redaction is default-ON; ``?redact=0`` (or false/no) opts out to raw values. The remaining query
    params carry the live UI theme colours (bg, panel, bronze, ...), as for the other report routes,
    so the recon report matches the operator's system theme at generation time."""
    params = dict(request.query_params)
    # Pop the known non-theme keys BEFORE treating the remainder as theme colour overrides, so
    # redact/print/tz/hour are never mistaken for a colour key. Only "0"/"false"/"no" opts out.
    do_redact = params.pop("redact", "1") not in ("0", "false", "no")
    for k in ("print", "tz", "hour", "_bust"):
        params.pop(k, None)
    theme = params or None   # remaining keys = theme colour overrides (None → default palette)

    eng = _load_engagement(engagement_id)
    if eng is None:
        raise HTTPException(status_code=404, detail="engagement not found")
    recon_runs = get_recon_runs(engagement_id)   # newest-first
    if not recon_runs:
        raise HTTPException(status_code=404, detail="no recon run for this engagement")

    passive_runs = _load_recon_osint_runs(engagement_id, "passive")
    attr_runs = _load_recon_osint_runs(engagement_id, "attribution")
    passive_agg = _aggregate_findings(passive_runs)
    attribution_events: list[dict] = []
    # attr_runs is newest-first; feed events OLDEST-first so _attribution_html's last-wins dedup
    # keeps the NEWEST run's verdict for a domain/ASN re-attributed across runs.
    for r in reversed(attr_runs):
        try:
            parsed = json.loads(r.get("findings_json") or "[]")
        except (ValueError, TypeError):
            parsed = None
        # Only a JSON list is a usable event set; a scalar/object (bad/legacy row) would otherwise
        # reach _attribution_html as non-dicts and raise. The sole writer always dumps a list.
        if isinstance(parsed, list):
            attribution_events.extend(parsed)
        else:
            log.warning("recon report: skipping unreadable attribution findings_json (engagement %s)",
                        engagement_id)

    active_recon = _active_recon_html(engagement_id)
    html = recon_report_html(eng, recon_runs, active_recon=active_recon,
                             attribution_events=attribution_events, passive_agg=passive_agg,
                             theme=theme, redact=do_redact)
    return HTMLResponse(content=html)
