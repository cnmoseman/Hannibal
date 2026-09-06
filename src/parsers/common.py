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
        # Structured L4 open ports (host/web-endpoint targets only). Carries no score — the
        # port *reasons* already drive ranking; this is the machine-readable shape the Active
        # funnel consumes on import ({port, proto, service, product, version}).
        self.ports: list[dict] = []
        # Scanner that produced this target (nmap/masscan/nessus/httpx). Set by the port-bearing
        # parsers so the import path shows honest provenance instead of guessing from port shape.
        self.source: str = ""

    def add(self, text: str, weight: float, severity: str) -> None:
        self.reasons.append({"text": text, "weight": weight, "severity": severity})
        self.score += weight

    def add_port(self, port, proto: str = "tcp", service: str = "", product: str = "",
                 version: str = "") -> None:
        """Record one structured open port. De-duped on (proto, port); a later call for the
        same (proto, port) only fills blanks (enrich), never overwrites a known value. Invalid
        or non-positive ports are ignored so a malformed fixture can't inject junk."""
        try:
            p = int(port)
        except (TypeError, ValueError):
            return
        if p <= 0:
            return
        for x in self.ports:
            if x["proto"] == proto and x["port"] == p:
                x["service"] = x["service"] or (service or "")
                x["product"] = x["product"] or (product or "")
                x["version"] = x["version"] or (version or "")
                return
        self.ports.append({"port": p, "proto": proto, "service": service or "",
                           "product": product or "", "version": version or ""})

    def tag(self, t: str) -> None:
        if t not in self.tags:
            self.tags.append(t)

    def finalize(self) -> dict:
        # Disabled principals can't authenticate — keep them visible but de-rank.
        if not self.enabled:
            self.score *= 0.3
            self.tag("disabled")
        self.reasons.sort(key=lambda r: SEVERITY_RANK.get(r["severity"], 0), reverse=True)
        d = {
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
        # Additive: only host/web-endpoint parsers that saw open ports emit this key, so every
        # identity parser's finalized dict stays byte-identical to before (existing test guarantee).
        if self.ports:
            d["ports"] = self.ports
        if self.source:
            d["source"] = self.source
        return d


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


def loads_first_json(raw: str) -> Any:
    """Best-effort extract of the first JSON value from a model reply.

    LLMs wrap JSON in ```json fences or append explanatory prose; this strips a leading
    fence, finds the first '{' or '[', and uses ``raw_decode`` so trailing text after a
    valid value is ignored. Returns the parsed value, or None when nothing parses. Mirrors
    the private helper in src/osint/ai_recon.py — kept here so parsers don't import across
    packages."""
    if not raw:
        return None
    s = raw.strip()
    if s.startswith("```"):
        # Drop a leading ```json / ``` fence line and any trailing fence.
        s = s.split("\n", 1)[1] if "\n" in s else ""
        if s.rstrip().endswith("```"):
            s = s.rstrip()[:-3]
        s = s.strip()
    start = min((i for i in (s.find("{"), s.find("[")) if i >= 0), default=-1)
    if start < 0:
        return None
    try:
        value, _ = json.JSONDecoder().raw_decode(s[start:])
        return value
    except json.JSONDecodeError:
        return None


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
