"""Shared helpers for the file-parser package.

A parser turns uploaded files into a ranked list of *targets* — nodes/accounts
worth attacking first — each carrying the concrete reasons it was flagged. The
shape here is deliberately generic so future parsers (other file types) reuse it.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Iterable

# Severity bands by accumulated score. Order matters (high → low).
SEVERITY_BANDS = [(40, "critical"), (25, "high"), (15, "medium"), (1, "low")]
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def band(score: float) -> str:
    for threshold, name in SEVERITY_BANDS:
        if score >= threshold:
            return name
    return "info"


class Target:
    """A single ranked target with its weighted reasons."""

    def __init__(self, name: str, ttype: str, domain: str = "", enabled: bool = True,
                 node_id: str = ""):
        self.name = name
        self.type = ttype          # user | computer | group | az-user | az-app | …
        self.domain = domain
        self.enabled = enabled
        self.node_id = str(node_id or "")  # AD SID or Entra object GUID — the real identifier
        self.score = 0.0
        self.tags: list[str] = []
        self.reasons: list[dict] = []

    def add(self, text: str, weight: float, severity: str) -> None:
        self.reasons.append({"text": text, "weight": weight, "severity": severity})
        self.score += weight

    def tag(self, t: str) -> None:
        if t not in self.tags:
            self.tags.append(t)

    def finalize(self) -> dict:
        # Disabled principals can't authenticate — keep them visible but de-rank.
        if not self.enabled:
            self.score *= 0.3
            self.tag("disabled")
        self.reasons.sort(key=lambda r: SEVERITY_RANK.get(r["severity"], 0), reverse=True)
        return {
            "name": self.name,
            "id": self.node_id,
            "type": self.type,
            "domain": self.domain,
            "enabled": self.enabled,
            "score": round(self.score, 1),
            "severity": band(self.score),
            "tags": self.tags,
            "reasons": self.reasons,
        }


def load_json(raw: bytes) -> Any:
    """Parse JSON or NDJSON (one object per line). Returns parsed value or None."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # NDJSON fallback (AzureHound can emit one object per line).
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                return None
        return rows or None


def prop(props: dict, key: str, default: Any = None) -> Any:
    """Case-insensitive lookup against a BloodHound `Properties` dict."""
    if not isinstance(props, dict):
        return default
    if key in props:
        return props[key]
    lk = key.lower()
    for k, v in props.items():
        if k.lower() == lk:
            return v
    return default


def years_since_epoch(value: Any) -> float | None:
    """Years between an epoch-seconds timestamp and now, or None if unusable."""
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return None
    if ts <= 0:
        return None
    return (time.time() - ts) / (365.25 * 24 * 3600)


def years_since_iso(value: Any) -> float | None:
    """Years between an ISO-8601 timestamp string and now, or None if unusable.

    AzureHound / MS Graph emit dates like `2025-10-07T21:51:47Z`; the trailing
    `Z` is normalized to `+00:00` for `datetime.fromisoformat`. Naive values are
    assumed UTC. Future dates (clock skew) return 0.0, not a negative age.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    years = (datetime.now(timezone.utc) - dt).total_seconds() / (365.25 * 24 * 3600)
    return max(years, 0.0)


def rank(targets: Iterable[Target]) -> list[dict]:
    """Finalize and sort targets by score (desc), dropping zero-signal nodes."""
    out = [t.finalize() for t in targets if t.reasons]
    out.sort(key=lambda d: d["score"], reverse=True)
    return out
