"""Adapter contract for the pluggable multi-source CVE enrichment layer.

Two kinds of provider sit behind the registry:

  • DISCOVERY sources answer "what real CVEs apply to this product+version?" — NVD,
    Shodan CVEDB, OSV, GHSA, VulnCheck, ENISA EUVD, and the offline Exploit-DB fallback.
    Each returns a list of normalized CVE dicts, or ``None`` to mean "I'm unavailable"
    (no key / no network / provider error). ``None`` vs ``[]`` is load-bearing: ``[]`` is a
    valid empty answer and does NOT trigger the offline fallback, ``None`` does.

  • SIGNAL sources overlay extra intel onto an already-discovered CVE set keyed by id —
    FIRST.org EPSS (exploit probability) and CVE Crowd (trending / exploited-in-the-wild).
    They return a ``{cve_id: {field: value}}`` overlay and never remove or override the core
    discovery fields; on any failure they return ``{}``.

Normalized CVE dict (extends the shape cve_lookup documented, adding the last three):
    {cve_id, cvss, severity, epss, kev, summary, source, sources[list],
     trending, exploited[, edb_id]}
Fields a given source can't provide are ``None`` (``""`` for summary). ``sources`` is the
union of every provider that reported the id; ``source`` stays the first/primary one for the
back-compat consumers that read a single string.

This is Hannibal's own contract, authored against each provider's OWN published API — not a
port of any third-party aggregator. Nothing here reads or paraphrases GPL source.
"""
from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable

import httpx

# CVSS confidence by provenance. NVD's own analysis is authoritative; VulnCheck mirrors NVD
# (NVD++) so it ranks next; the ecosystem/aggregator feeds and Shodan CVEDB are good but
# secondary; the offline Exploit-DB lead carries no score at all. When two providers disagree
# on a base score, the higher-authority number wins (see merge_records).
AUTHORITY: dict[str, int] = {
    "nvd": 100,
    "vulncheck": 90,
    "cvedb": 70,
    "euvd": 60,
    "ghsa": 50,
    "osv": 40,
    "exploitdb": 10,
}


@runtime_checkable
class DiscoverySource(Protocol):
    async def discover(self, product: str, version: str, *,
                       client: httpx.AsyncClient, limit: int) -> Optional[list[dict]]:
        """Real CVEs for product(+version). ``None`` = unavailable (drives fallback);
        ``[]`` = available but nothing matched. Never raises."""
        ...


@runtime_checkable
class SignalSource(Protocol):
    async def enrich(self, cve_ids: list[str], *, client: httpx.AsyncClient) -> dict:
        """Per-CVE overlay fragments ``{cve_id: {field: value}}``. ``{}`` on any failure or
        when nothing is known. Never raises, never removes core fields."""
        ...


def normalized(cve_id: str, *, cvss=None, severity=None, epss=None, kev=None,
               summary: str = "", source: str = "", sources: Optional[list[str]] = None,
               trending=None, exploited=None, edb_id=None) -> dict:
    """Build one normalized CVE dict with every key present (keeps merge/consumers total)."""
    rec = {
        "cve_id": (cve_id or "").strip().upper() or None,
        "cvss": cvss,
        "severity": (str(severity).lower() if severity else None),
        "epss": epss,
        "kev": kev,
        "summary": summary or "",
        "source": source or (sources[0] if sources else ""),
        "sources": list(sources) if sources else ([source] if source else []),
        "trending": trending,
        "exploited": exploited,
    }
    if edb_id is not None:
        rec["edb_id"] = edb_id
    return rec


def _authority(sources) -> int:
    return max((AUTHORITY.get(s, 30) for s in (sources or [])), default=0)


def _bool_or(a, b):
    """OR two tri-state (True/False/None) signal flags: any True wins, else any False, else None."""
    if a is True or b is True:
        return True
    if a is False or b is False:
        return False
    return None


def _coerce(c: dict) -> tuple[str, dict]:
    """Return (upper cve_id, a record with every normalized key) for one raw provider dict."""
    cid = str(c.get("cve_id") or c.get("id") or "").strip().upper()
    srcs = list(c.get("sources") or ([] if not c.get("source") else [c["source"]]))
    rec = {
        "cve_id": cid or None,
        "cvss": c.get("cvss"),
        "severity": (str(c.get("severity")).lower() if c.get("severity") else None),
        "epss": c.get("epss"),
        "kev": c.get("kev"),
        "summary": c.get("summary") or "",
        "source": (c.get("source") or (srcs[0] if srcs else "")),
        "sources": srcs,
        "trending": c.get("trending"),
        "exploited": c.get("exploited"),
    }
    if c.get("edb_id") is not None:
        rec["edb_id"] = c.get("edb_id")
    return cid, rec


def merge_records(lists) -> list[dict]:
    """De-duplicate CVE dicts across providers into one authoritative set.

    Keyed by upper-cased ``cve_id``. ``sources`` is unioned; the CVSS/severity of the
    highest-AUTHORITY provider wins (NVD beats a secondary score for the same id); other
    scalar fields fill in first-seen-wins; KEV/trending/exploited OR together; EPSS fills if
    absent. Records with no ``cve_id`` (e.g. an Exploit-DB lead) are preserved as-is, in order.
    Order-preserving on first appearance. Pure — no I/O, never raises."""
    out: dict[str, dict] = {}
    auth: dict[str, int] = {}        # authority of whoever currently owns each id's cvss
    order: list[str] = []
    extras: list[dict] = []
    for lst in lists or []:
        for c in (lst or []):
            if not isinstance(c, dict):
                continue
            cid, rec = _coerce(c)
            if not cid:
                extras.append(rec)
                continue
            if cid not in out:
                out[cid] = rec
                order.append(cid)
                auth[cid] = _authority(rec["sources"]) if rec["cvss"] is not None else -1
                continue
            cur = out[cid]
            for s in rec["sources"]:
                if s and s not in cur["sources"]:
                    cur["sources"].append(s)
            inc = _authority(rec["sources"])
            if rec["cvss"] is not None and inc > auth[cid]:
                cur["cvss"] = rec["cvss"]
                if rec["severity"]:
                    cur["severity"] = rec["severity"]
                auth[cid] = inc
            elif cur["cvss"] is None and rec["cvss"] is not None:
                cur["cvss"] = rec["cvss"]
                if rec["severity"] and not cur["severity"]:
                    cur["severity"] = rec["severity"]
                auth[cid] = inc
            for k in ("severity", "summary", "category", "edb_id"):
                if not cur.get(k) and rec.get(k):
                    cur[k] = rec[k]
            for k in ("kev", "trending", "exploited"):
                cur[k] = _bool_or(cur.get(k), rec.get(k))
            if cur.get("epss") is None and rec.get("epss") is not None:
                cur["epss"] = rec["epss"]
    return [out[cid] for cid in order] + extras
