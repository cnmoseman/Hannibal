"""Persist attack-surface scores as per-asset osint_findings rows.

Runs after a scan completes: re-aggregates all of an engagement's complete runs,
scores the surface, and replaces the engagement's `source='asset_score'` findings
with one row per asset. Storing per-asset (not a single blob) lets scan-diff track
a host's score over time and lets autopilot targeting (Phase E) consume individual
assets. `load_surface` reassembles the leaderboard for the panel/report.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from src.database import EXCLUDE_RECON_REPORT_MODES_SQL, get_conn
from src.scoring.extract import _host_of, score_surface

log = logging.getLogger(__name__)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _store(engagement_id: str, surface: dict) -> None:
    now = _now()
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM osint_findings WHERE engagement_id=? AND source='asset_score'",
            (engagement_id,),
        )
        for a in surface.get("assets", []):
            conn.execute(
                "INSERT INTO osint_findings (engagement_id, source, finding_type, title, data_json, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (engagement_id, "asset_score", "asset_score", a.get("host", ""), json.dumps(a), now),
            )


def rescore_engagement(engagement_id: str, extra: dict | None = None) -> dict:
    """Aggregate all complete runs, score, persist per-asset rows, return the surface.
    Best-effort: never raises into the scan lifecycle.

    `extra` carries the surface-probe output ({"mail": [...], "asset_signals": [...]})
    computed by the async scan handler; it's merged into the aggregate so the probe's
    signals (takeover, TLS, headers, …) count toward the score."""
    try:
        from src.api.routes.report_full import _aggregate_findings
        with get_conn() as conn:
            runs = [dict(r) for r in conn.execute(
                # Exclude recon-only modes (attribution): asset scoring aggregates scan findings, not
                # the recon engine's phase rows (which add nothing to the aggregate and skew apex).
                f"SELECT * FROM osint_runs WHERE engagement_id=? AND status='complete'"
                f"{EXCLUDE_RECON_REPORT_MODES_SQL}",
                (engagement_id,)).fetchall()]
        if not runs:
            return {"apex": "", "report_score": 0.0, "assets": []}
        apex = _host_of(str(runs[-1].get("target") or ""))
        aggregate = _aggregate_findings(runs)
        if extra:
            if extra.get("mail"):
                aggregate["mail"] = (aggregate.get("mail") or []) + list(extra["mail"])
            if extra.get("asset_signals"):
                aggregate["asset_signals"] = list(extra["asset_signals"])
        surface = score_surface(aggregate, apex)
        _store(engagement_id, surface)
        return surface
    except Exception:
        log.warning("attack-surface rescore failed for %s", engagement_id, exc_info=True)
        return {"apex": "", "report_score": 0.0, "assets": []}


def store_ranking(engagement_id: str, result: dict) -> None:
    """Persist the initial-access ranking as a single blob row (replace on re-run).
    Kept out of the findings list/report via the source='initial_access' filter."""
    now = _now()
    payload = {**result, "ranked_at": now}
    with get_conn() as conn:
        conn.execute(
            "DELETE FROM osint_findings WHERE engagement_id=? AND source='initial_access'",
            (engagement_id,),
        )
        conn.execute(
            "INSERT INTO osint_findings (engagement_id, source, finding_type, title, data_json, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (engagement_id, "initial_access", "initial_access", "Initial Access Ranking",
             json.dumps(payload), now),
        )


def load_ranking(engagement_id: str) -> dict:
    """Reload the persisted initial-access ranking, or an empty shell if none."""
    empty = {"analysis_mode": None, "warning": None, "targets": [], "count": 0}
    with get_conn() as conn:
        row = conn.execute(
            "SELECT data_json FROM osint_findings "
            "WHERE engagement_id=? AND source='initial_access' ORDER BY created_at DESC LIMIT 1",
            (engagement_id,)).fetchone()
    if not row:
        return empty
    try:
        return json.loads(row["data_json"])
    except (ValueError, TypeError):
        return empty


def load_surface(engagement_id: str) -> dict:
    """Reassemble the stored leaderboard: {report_score, assets[]} worst-first."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT data_json FROM osint_findings "
            "WHERE engagement_id=? AND source='asset_score'",
            (engagement_id,)).fetchall()
    assets: list[dict] = []
    for r in rows:
        try:
            assets.append(json.loads(r["data_json"]))
        except (ValueError, TypeError):
            continue
    assets.sort(key=lambda a: (-a.get("score", 0), a.get("host", "")))
    top = sorted((a.get("score", 0) for a in assets), reverse=True)[:5]
    report = round(sum(top) / len(top), 1) if top else 0.0
    return {"report_score": report, "assets": assets}
