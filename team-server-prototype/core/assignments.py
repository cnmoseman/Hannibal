"""Assignment ↔ finding matching — the pure rule behind auto-advance on push.

When an operator pushes a finding on a target a lead has assigned them, that
assignment should move `assigned` → `in_progress` on its own, so the Command
Post's coverage view reflects real work with no manual click. The matching rule
here is the SAME one the dashboard coverage annotation uses (core.metrics):

  * host / ip / asset  → the target matches a finding's `asset` (case-insensitive)
  * cve                → the target matches any finding's `data.cve_ids` (upper)

stdlib-only and side-effect free: it decides WHICH assignments to advance; the
caller (the push handler) performs the guarded, operator-scoped status write.
"""

from __future__ import annotations

from typing import Any, Iterable


def touched_targets(findings: Iterable[Any]) -> tuple[set[str], set[str]]:
    """The (assets, cves) a batch of pushed findings covers, normalized for matching:
    assets lower-cased, CVE ids upper-cased. Accepts `core.fingerprint.Finding`
    objects (or anything exposing `.asset` and `.data`).

    CVEs are read from `data['cve_ids']` — the key the HC sync producer writes
    (operator_agent.sync._row_data), the same one core.metrics reads for coverage, so
    the badge and the auto-advance stay in lockstep. `data` that is not a dict (a
    malformed push) contributes no CVEs rather than raising."""
    assets: set[str] = set()
    cves: set[str] = set()
    for f in findings:
        asset = (getattr(f, "asset", "") or "").strip()
        if asset:
            assets.add(asset.lower())
        data = getattr(f, "data", None)
        if not isinstance(data, dict):
            continue
        ids = data.get("cve_ids") or []
        if isinstance(ids, str):
            ids = [ids]
        for cid in ids:
            if cid:
                cves.add(str(cid).strip().upper())
    return assets, cves


def assignments_to_advance(assignments: Iterable[dict], assets: set[str],
                           cves: set[str]) -> list[int]:
    """Ids of the assignments a push should auto-advance: those currently `assigned`
    whose target is touched by the pushed findings. Only `assigned` items qualify —
    an in-progress or done item is never reopened. A blank target never matches
    (mirrors the coverage annotation, and the API forbids empty targets anyway)."""
    out: list[int] = []
    for a in assignments:
        if (a.get("status") or "") != "assigned":
            continue
        ttype = (a.get("target_type") or "").strip().lower()
        tval = (a.get("target_value") or "").strip()
        if not tval:
            continue
        matched = (tval.upper() in cves) if ttype == "cve" else (tval.lower() in assets)
        if matched:
            out.append(a["id"])
    return out
