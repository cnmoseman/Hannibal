"""Operator presence classification — the pure rule behind the Command Post's live dots.

Given a server-stamped `last_seen` and the current time, decide whether an operator is
`online`, `idle`, or `stale`; and (for the lead roster) surface an enrolled operator who has
NEVER been seen as `never`. stdlib-only and side-effect free, unit-tested independently like
core.assignments — the app writes presence at the mTLS chokepoints, this only reads it back.

Thresholds (seconds since last_seen):
  * <= online_secs  -> "online"
  * <= idle_secs    -> "idle"
  * otherwise       -> "stale"
A blank/unparseable last_seen is treated as "stale" (garbage never reads as live), reusing
core.fingerprint.parse_instant for robust ISO-8601 parsing.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from core.fingerprint import parse_instant


def _as_datetime(now: datetime | str) -> datetime:
    """Coerce `now` (a datetime or an ISO string) to an aware UTC datetime. An unparseable
    string falls back to the real current time so a caller can never accidentally freeze the
    clock at epoch and mark everyone online."""
    if isinstance(now, datetime):
        return now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    inst = parse_instant(now) if isinstance(now, str) else None
    return inst if inst is not None else datetime.now(timezone.utc)


def classify(last_seen: str, now: datetime | str,
             online_secs: int = 120, idle_secs: int = 600) -> str:
    """"online" | "idle" | "stale" for one `last_seen`. Blank/unparseable -> "stale". A
    last_seen at-or-after `now` (clock skew) reads as "online" rather than negative-age noise."""
    inst = parse_instant(last_seen)
    if inst is None:
        return "stale"
    age = (_as_datetime(now) - inst).total_seconds()
    if age <= online_secs:
        return "online"
    if age <= idle_secs:
        return "idle"
    return "stale"


def _collapse(rows: Iterable[dict]) -> dict[str, dict]:
    """Collapse multiple (operator, engagement) presence rows to ONE per operator, keeping the
    freshest last_seen (the operator is 'online' if online anywhere). Rows without a parseable
    last_seen only win when the operator has no parseable row at all."""
    best: dict[str, dict] = {}
    best_inst: dict[str, datetime] = {}
    for r in rows:
        op = r.get("operator_id") or ""
        if not op:
            continue
        inst = parse_instant(r.get("last_seen") or "")
        cur = best_inst.get(op)
        if op not in best or (inst is not None and (cur is None or inst > cur)):
            best[op] = dict(r)
            if inst is not None:
                best_inst[op] = inst
    return best


def annotate(rows: list[dict], now: datetime | str,
             online_secs: int = 120, idle_secs: int = 600) -> list[dict]:
    """Collapse presence rows to one per operator (freshest last_seen) and tag each with a
    "state". Returns rows sorted by operator_id — the shape /v1/presence and the metrics
    passthrough return."""
    out: list[dict] = []
    for op, r in _collapse(rows).items():
        row = dict(r)
        row["operator_id"] = op
        row["state"] = classify(row.get("last_seen") or "", now, online_secs, idle_secs)
        out.append(row)
    out.sort(key=lambda x: x["operator_id"])
    return out


def roster_presence(roster: list[dict], presence_rows: list[dict], now: datetime | str,
                    online_secs: int = 120, idle_secs: int = 600) -> list[dict]:
    """Merge the enrolled operator roster (list_operators(): {id, status, engagements}) with
    presence so a never-seen enrolled operator surfaces as state "never" instead of vanishing.
    Every roster operator appears; a presence row with no matching roster entry is also included
    (an operator seen but since revoked from the roster) so the lead never loses a live signal."""
    seen = _collapse(presence_rows)
    out: list[dict] = []
    covered: set[str] = set()
    for o in roster:
        op = o.get("id") or ""
        if not op:
            continue
        covered.add(op)
        r = seen.get(op)
        row = {
            "operator_id": op,
            "status": o.get("status", ""),
            "engagements": list(o.get("engagements") or []),
        }
        if r is None:
            row["state"] = "never"
            row["last_seen"] = ""
            row["last_activity"] = ""
            row["source_ip"] = ""
        else:
            row["state"] = classify(r.get("last_seen") or "", now, online_secs, idle_secs)
            row["last_seen"] = r.get("last_seen") or ""
            row["last_activity"] = r.get("last_activity") or ""
            row["source_ip"] = r.get("source_ip") or ""
        out.append(row)
    for op, r in seen.items():
        if op in covered:
            continue
        out.append({
            "operator_id": op, "status": "", "engagements": [],
            "state": classify(r.get("last_seen") or "", now, online_secs, idle_secs),
            "last_seen": r.get("last_seen") or "",
            "last_activity": r.get("last_activity") or "",
            "source_ip": r.get("source_ip") or "",
        })
    out.sort(key=lambda x: x["operator_id"])
    return out
