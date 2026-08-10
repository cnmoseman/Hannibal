"""Minimal live aggregate dashboard (server-rendered HTML).

Pure presentation over the current aggregate map — no DB, no core mutation.
Shows a severity rollup and per-operator finding counts across all engagements.
"""

from __future__ import annotations

import html
from typing import Iterable

# Highest-first ordering for the severity rollup.
SEV_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]


def _rollup(aggregates: Iterable) -> tuple[dict[str, int], dict[str, int], int]:
    """Return (severity_counts, per_operator_counts, total)."""
    sev: dict[str, int] = {}
    ops: dict[str, int] = {}
    total = 0
    for agg in aggregates:
        total += 1
        s = (getattr(agg, "severity", "") or "unknown").lower()
        sev[s] = sev.get(s, 0) + 1
        for op in getattr(agg, "reported_by", None) or ():
            ops[op] = ops.get(op, 0) + 1
    return sev, ops, total


def _sev_rows(sev: dict[str, int]) -> str:
    ordered = [s for s in SEV_ORDER if s in sev]
    ordered += sorted(k for k in sev if k not in SEV_ORDER)
    return "".join(
        f'<tr><td class="sev sev-{html.escape(s)}">{html.escape(s)}</td>'
        f"<td>{sev[s]}</td></tr>"
        for s in ordered
    ) or '<tr><td colspan="2" class="empty">no findings yet</td></tr>'


def _op_rows(ops: dict[str, int]) -> str:
    return "".join(
        f"<tr><td>{html.escape(op)}</td><td>{n}</td></tr>"
        for op, n in sorted(ops.items(), key=lambda kv: (-kv[1], kv[0]))
    ) or '<tr><td colspan="2" class="empty">no operators yet</td></tr>'


def render(aggregates: Iterable) -> str:
    """Render the full HTML page for `GET /`."""
    aggregates = list(aggregates)
    sev, ops, total = _rollup(aggregates)
    engagements = len({getattr(a, "engagement_id", "") for a in aggregates})

    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="10">
<title>Hannibal · Command Post</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
         margin: 0; padding: 2rem; background: #0f1115; color: #e6e6e6; }}
  h1 {{ font-size: 1.1rem; letter-spacing: .04em; margin: 0 0 .25rem; }}
  .sub {{ opacity: .6; margin: 0 0 1.5rem; }}
  .grid {{ display: grid; gap: 1.5rem; grid-template-columns: repeat(auto-fit,minmax(240px,1fr)); }}
  .card {{ background: #171a21; border: 1px solid #262b36; border-radius: 8px; padding: 1rem 1.25rem; }}
  .card h2 {{ font-size: .8rem; text-transform: uppercase; letter-spacing: .08em; opacity: .7; margin: 0 0 .75rem; }}
  table {{ width: 100%; border-collapse: collapse; }}
  td {{ padding: .3rem .25rem; border-bottom: 1px solid #22262f; }}
  td:last-child {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .empty {{ opacity: .4; text-align: center; }}
  .stat {{ font-size: 2rem; font-weight: 600; }}
  .sev {{ text-transform: uppercase; font-size: .75rem; letter-spacing: .05em; }}
  .sev-critical {{ color: #ff5c72; }}
  .sev-high {{ color: #ff9f45; }}
  .sev-medium {{ color: #ffd447; }}
  .sev-low {{ color: #7fd1ff; }}
  .sev-info, .sev-unknown {{ color: #9aa4b2; }}
</style></head><body>
<h1>HANNIBAL · COMMAND POST</h1>
<p class="sub">live aggregate — auto-refresh 10s</p>
<div class="grid">
  <div class="card"><h2>Findings</h2><div class="stat">{total}</div></div>
  <div class="card"><h2>Engagements</h2><div class="stat">{engagements}</div></div>
  <div class="card"><h2>Operators</h2><div class="stat">{len(ops)}</div></div>
  <div class="card"><h2>Severity rollup</h2>
    <table>{_sev_rows(sev)}</table></div>
  <div class="card"><h2>Per-operator</h2>
    <table>{_op_rows(ops)}</table></div>
</div>
</body></html>"""
