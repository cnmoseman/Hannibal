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

import csv
import io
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


def deconfliction(assignments: Iterable[dict]) -> list[dict]:
    """Group assignments by target so a lead or operator can see who is on what and
    spot collisions — a target two or more DISTINCT operators are assigned. Grouping
    is per engagement and per normalized (case/space-folded) target value, so the same
    IP under two engagements is never a false collision. Rows sort collisions first,
    then by how many operators are on the target, then by value.

    Each row: {engagement_id, value, types[], operators[{operator,status}], collision}.
    """
    groups: dict[tuple, dict] = {}
    for a in assignments:
        tval = (a.get("target_value") or "").strip()
        op = a.get("operator_id") or ""
        if not tval or not op:
            continue
        eng = a.get("engagement_id") or ""
        key = (eng, tval.lower())
        g = groups.setdefault(key, {"engagement_id": eng, "value": tval,
                                    "types": set(), "operators": {}})
        ttype = (a.get("target_type") or "").strip().lower()
        if ttype:
            g["types"].add(ttype)
        # Last write wins per operator (an operator has at most one live status on a
        # target); keep whatever the store returned last for them. Priority (ITEM 9) rides
        # alongside so a lead map / CSV can rank by it; defaults to 'normal'.
        g["operators"][op] = {"status": (a.get("status") or "assigned").lower(),
                              "priority": (a.get("priority") or "normal").lower(),
                              "id": a.get("id")}
    rows: list[dict] = []
    for g in groups.values():
        ops = [{"operator": op, "status": g["operators"][op]["status"],
                "priority": g["operators"][op]["priority"],
                "id": g["operators"][op]["id"]} for op in sorted(g["operators"])]
        rows.append({"engagement_id": g["engagement_id"], "value": g["value"],
                     "types": sorted(g["types"]), "operators": ops,
                     "collision": len(ops) > 1})
    rows.sort(key=lambda r: (not r["collision"], -len(r["operators"]),
                             r["engagement_id"], r["value"].lower()))
    return rows


def deconfliction_csv(rows: Iterable[dict]) -> str:
    """Render deconfliction rows (the output of `deconfliction`) as CSV a lead can drop
    into an engagement report — one line per target, in the order `deconfliction`
    already produces (collisions first, then most-covered). stdlib-only and pure, so it
    stays in lockstep with the map the dashboard shows.

    Columns: engagement_id, target, target_types, operator_count, collision, operators.
    `target_types` and `operators` are "; "-joined; each operator reads "op:status";
    `collision` is "yes"/"no" so the file is readable without a legend. A blank input
    yields just the header line. Uses "\\n" line endings for a deterministic artifact."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["engagement_id", "target", "target_types",
                "operator_count", "collision", "operators"])
    for r in rows:
        ops = r.get("operators") or []
        w.writerow([
            r.get("engagement_id", ""),
            r.get("value", ""),
            "; ".join(r.get("types") or []),
            len(ops),
            "yes" if r.get("collision") else "no",
            "; ".join(f"{o.get('operator', '')}:{o.get('status', '')}" for o in ops),
        ])
    return buf.getvalue()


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
