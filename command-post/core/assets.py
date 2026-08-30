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


# Per-finding enrichment the client pushed into `data` — surfaced on the detail view so
# the CP shows what a lead would see on the HC's Active host panel (minus what the CP was
# never sent, e.g. live screenshots). Only non-empty values are included.
_DETAIL_FIELDS = ("endpoint", "category", "description", "remediation", "evidence",
                  "command", "cvss", "epss", "cwe", "attack_technique_id",
                  "exploitable", "verified", "first_seen", "created_at")


def _merge_host(findings: Iterable[dict]) -> dict:
    """Fold the per-asset host blob the client pushed into `data['host']` across an
    asset's findings into one dict. The HC attaches the host blob to ONE carrier finding
    per asset (its lowest-fingerprint finding), not every finding, so there is normally a
    single contributor — but we still merge defensively (first non-empty value wins per
    field) so a re-key or a partial push can never blank out a field another finding
    carried. Returns {} when no finding carries host data — the caller omits the key."""
    # FINGERPRINT order so the current carrier (the asset's lowest-fingerprint finding, which the
    # HC attaches the fresh blob to) is seen first; its fields then win over a stale blob left on a
    # finding that used to be the carrier before a re-key.
    merged: dict = {}
    for f in sorted(findings, key=lambda x: str(x.get("fingerprint") or "")):
        data = f.get("data")
        if not isinstance(data, dict):
            continue
        host = data.get("host")
        if not isinstance(host, dict):
            continue
        for k, v in host.items():
            if k in merged:
                continue
            if v in (None, "", [], {}):
                continue
            merged[k] = v
    return merged


def asset_detail(findings: Iterable[dict], asset: str,
                 assignments: Iterable[dict] | None = None) -> dict | None:
    """Everything the CP holds about ONE asset: its grid summary row plus every finding
    on it (most-severe first) with the enrichment folded into `data`. Case-insensitive
    asset match. Returns None when the asset has no findings (a 404 for the caller).

    Each finding: title, severity, source, cve_ids, reported_by, last_seen, plus any
    non-empty _DETAIL_FIELDS (endpoint, description, remediation, evidence, cvss, ...)."""
    key = (asset or "").strip().lower()
    if not key:
        return None
    mine = [f for f in findings if (f.get("asset") or "").strip().lower() == key]
    if not mine:
        return None
    grid = asset_grid(mine, assignments)     # exactly one summary row for this asset
    summary = grid[0] if grid else {"asset": asset}
    items: list[dict] = []
    for f in mine:
        data = f.get("data") if isinstance(f.get("data"), dict) else {}
        item = {
            "fingerprint": f.get("fingerprint") or "",   # lets the dashboard offer a per-finding withdraw
            "title": f.get("title") or "",
            "severity": _sev(f.get("severity")),
            "source": f.get("source") or "",
            "cve_ids": _cves_of(data),
            "reported_by": sorted(f.get("reported_by") or []),
            "last_seen": f.get("last_seen") or "",
        }
        for k in _DETAIL_FIELDS:
            v = data.get(k)
            if v not in (None, "", [], {}):
                item[k] = v
        items.append(item)
    items.sort(key=lambda r: _SEV_RANK.get(r["severity"], 5))
    summary["findings"] = items
    host = _merge_host(mine)
    if host:
        summary["host"] = host
    return summary
