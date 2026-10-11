"""Recon run-record helpers (ADR R7) — the recon-side view of the shared `autopilot_runs`
table and the `findings` store.

Recon code persists runs and findings ONLY through these wrappers, never through the raw
`create_run_record`/`record_finding`: the wrappers pin `kind='recon'` and `source='recon_run'`
so a recon run can never be mislabeled 'autopilot' (which would leak it into the offensive
report's run list) and a recon finding can never be stored under the autopilot source.
"""
from __future__ import annotations

from src.autopilot.findings import (
    create_run_record,
    get_engagement_runs,
    get_run_findings,
    record_finding,
    verify_run_findings,
)
from src.recon.autonomy import normalize

# The recon flavour's stable tags in the two shared tables.
RECON_KIND = "recon"
RECON_SOURCE = "recon_run"


def create_recon_run(
    engagement_id: str,
    *,
    target: str,
    autonomy,
    engagement_type: str = "recon",
    time_cap_secs: float | None = None,
    run_id: str | None = None,
) -> str:
    """Persist a recon run, returning its id. Pins kind='recon' and stores the normalized
    autonomy dial level (a garbage/absent level degrades to the safe default, never raises)."""
    return create_run_record(
        engagement_id,
        target=target,
        engagement_type=engagement_type,
        kind=RECON_KIND,
        autonomy=normalize(autonomy).value,
        time_cap_secs=time_cap_secs,
        run_id=run_id,
    )


def record_recon_finding(engagement_id: str, run_id: str, finding: dict) -> None:
    """Persist a recon finding under source='recon_run'."""
    record_finding(engagement_id, run_id, finding, source=RECON_SOURCE)


def get_recon_run_findings(run_id: str) -> list[dict]:
    """A recon run's findings (source='recon_run')."""
    return get_run_findings(run_id, source=RECON_SOURCE)


def verify_recon_run_findings(run_id: str) -> list[dict]:
    """Cite-or-omit integrity check over a recon run's findings."""
    return verify_run_findings(run_id, source=RECON_SOURCE)


def get_recon_runs(engagement_id: str) -> list[dict]:
    """An engagement's recon runs (newest first), excluding offensive autopilot runs."""
    return get_engagement_runs(engagement_id, kind=RECON_KIND)
