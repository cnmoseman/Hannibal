"""Per-asset triage rows for the Command Post asset grid.

The lead's asset view collapses every pushed finding into ONE row per asset carrying:
the worst severity on it, how many findings it has, the union of technology tags and
CVE ids seen on it, whether any of those CVEs is known-exploited (KEV), a priority
score, and which operators are already assigned to it. The grid filters on the tech
tags (search "wordpress" -> every WordPress asset) and multi-selects rows to bulk-assign.

Pure and stdlib-only, so it is unit-testable without a DB or the app and stays in
lockstep with the coverage/deconfliction logic that reads the same finding shape.
"""

from __future__ import annotations

from typing import Any, Iterable

# Worst-severity -> base priority. Mirrors the metrics severity bands; the grid sorts
# on the composite score below, not raw severity, so a much-hit high can outrank a
# lone critical when the lead wants blast radius.
_SEV_SCORE = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 5}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def _sev(v: Any) -> str:
    s = (str(v or "")).strip().lower()
    return s if s in _SEV_RANK else "unknown"


def _worst(sevs: Iterable[str]) -> str:
    return min((s for s in sevs), key=lambda s: _SEV_RANK.get(s, 5), default="unknown")


def _tech_of(data: Any) -> list[str]:
    """Normalized tech tags from a finding's data blob. Accepts data['tech'] as a list
    or a single string; lower-cased, blanks dropped. Non-dict data contributes none."""
    if not isinstance(data, dict):
        return []
    raw = data.get("tech") or data.get("technologies") or []
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for t in raw:
        t = (str(t or "")).strip().lower()
        if t:
            out.append(t)
    return out


def _cves_of(data: Any) -> list[str]:
    if not isinstance(data, dict):
        return []
    ids = data.get("cve_ids") or []
    if isinstance(ids, str):
        ids = [ids]
    return [str(c).strip().upper() for c in ids if c]


def _priority(worst: str, count: int, kev: bool) -> int:
    """Composite priority: severity base + a capped volume bonus + a KEV surcharge.
    Deterministic and explainable — a lead can see why a row ranks where it does."""
    base = _SEV_SCORE.get(worst, 5)
    volume = min(max(count - 1, 0), 10) * 2      # up to +20 for blast radius
    return base + volume + (25 if kev else 0)    # KEV = actively exploited -> top


def asset_grid(findings: Iterable[dict], assignments: Iterable[dict] | None = None) -> list[dict]:
    """One triage row per named asset, most-urgent first.

    Each row: {asset, tech[], cves[], kev, worst, count, priority, operators[]}.
    `findings`: dicts with `severity`, `asset`, and `data` ({tech[], cve_ids[], kev}).
    `assignments`: dicts with `operator_id`, `target_type` (host/ip/asset/cve),
    `target_value`; used to badge who is already on each asset (name match for
    host/ip/asset, CVE match for cve). Assignments never gate — annotation only.
    The unattributed bucket is dropped: it is not a real, assignable target.
    """
    sevs: dict[str, list[str]] = {}
    tech: dict[str, set[str]] = {}
    cves: dict[str, set[str]] = {}
    kev: dict[str, bool] = {}
    for f in findings:
        asset = (f.get("asset") or "").strip()
        if not asset:
            continue
        sevs.setdefault(asset, []).append(_sev(f.get("severity")))
        data = f.get("data")
        for t in _tech_of(data):
            tech.setdefault(asset, set()).add(t)
        for c in _cves_of(data):
            cves.setdefault(asset, set()).add(c)
        if isinstance(data, dict) and data.get("kev"):
            kev[asset] = True

    # Who is on each asset (badging): host/ip/asset by normalized name, cve by the
    # asset's CVE set. Same rule the metrics coverage annotation uses.
    norm: dict[str, list[str]] = {}
    for a in sevs:
        norm.setdefault(a.lower(), []).append(a)
    ops: dict[str, set[str]] = {}
    for asg in (assignments or []):
        op = asg.get("operator_id") or ""
        tval = (asg.get("target_value") or "").strip()
        if not op or not tval:
            continue
        if (asg.get("target_type") or "").strip().lower() == "cve":
            cve = tval.upper()
            for a, cs in cves.items():
                if cve in cs:
                    ops.setdefault(a, set()).add(op)
        else:
            for a in norm.get(tval.lower(), ()):
                ops.setdefault(a, set()).add(op)

    rows = []
    for asset, sv in sevs.items():
        worst = _worst(sv)
        is_kev = kev.get(asset, False)
        rows.append({
            "asset": asset,
            "tech": sorted(tech.get(asset, set())),
            "cves": sorted(cves.get(asset, set())),
            "kev": is_kev,
            "worst": worst,
            "count": len(sv),
            "priority": _priority(worst, len(sv), is_kev),
            "operators": sorted(ops.get(asset, set())),
        })
    # Highest priority first; ties broken by worst severity then name for a stable order.
    rows.sort(key=lambda r: (-r["priority"], _SEV_RANK.get(r["worst"], 5), r["asset"].lower()))
    return rows
