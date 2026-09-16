"""AS ↔ organization-name lookups via RIPE-DB Whois REST.

Two directions:
  - `asn_org_lookup(asn)`  — given an ASN, return the aut-num's registered org name
                              (from `as-name` / `descr` / referenced `organisation` object).
  - `org_to_asns(name)`     — given an org name, return the aut-num objects whose
                              text matches — the reverse discovery pathway used by
                              the attribution engine.

Both talk to RIPE-DB's `search.json`, which mirrors RADb / APNIC / ARIN / LACNIC /
AFRINIC / RIPE. Keyless, JSON. Pure extractors are separated from network I/O so
tests can drive the parser with a fixture payload and skip HTTP entirely.
"""
from __future__ import annotations

import re
from typing import Optional

from src.osint import http_client

# ── Pure extractors (unit-testable, no network) ────────────────────────────
_RIPE_SEARCH = "https://rest.db.ripe.net/search.json"


def _attr_values(obj: dict, name: str) -> list[str]:
    """Pull every `attribute` value with the given name from a RIPE-DB object."""
    attrs = (((obj or {}).get("attributes") or {}).get("attribute")) or []
    out: list[str] = []
    for a in attrs:
        if isinstance(a, dict) and a.get("name") == name:
            v = a.get("value")
            if isinstance(v, str) and v.strip():
                out.append(v.strip())
    return out


def _object_source(obj: dict) -> str:
    """The mirror source that supplied this object (RIPE, RADB, ARIN…)."""
    src = ((obj or {}).get("source") or {}).get("id") or ""
    return str(src).upper()


def extract_asn_org(payload: dict | None) -> dict:
    """Parse a `search.json` response for an aut-num query into a single org record.

    Returns {asn, as_name, descr, org_handle, source}. Prefers the first aut-num
    object in the response — RIPE's inverse-mirror handling can surface multiple
    when the same ASN is registered in more than one IRR, but they all describe
    the same AS. Empty dict if nothing matches.
    """
    if not isinstance(payload, dict):
        return {}
    objects = (((payload.get("objects") or {}).get("object")) or [])
    for obj in objects:
        if (obj or {}).get("type") != "aut-num":
            continue
        aut_nums = _attr_values(obj, "aut-num")
        if not aut_nums:
            continue
        return {
            "asn": aut_nums[0].strip().upper().lstrip("AS"),
            "as_name": (_attr_values(obj, "as-name") or [""])[0],
            "descr": " / ".join(_attr_values(obj, "descr"))[:200],
            "org_handle": (_attr_values(obj, "org") or [""])[0],
            "source": _object_source(obj),
        }
    return {}


def extract_asn_candidates(payload: dict | None, org_hint: str = "") -> list[dict]:
    """Parse a `search.json` free-text response into a list of aut-num records.

    Each record is {asn, as_name, descr, org_handle, source, match_quality} where
    match_quality is 'strong' when the as-name / descr / org_handle contains the
    normalized `org_hint` string, otherwise 'weak'. De-duplicated by ASN.
    """
    if not isinstance(payload, dict):
        return []
    hint_norm = _normalize(org_hint) if org_hint else ""
    seen: set[str] = set()
    out: list[dict] = []
    objects = (((payload.get("objects") or {}).get("object")) or [])
    for obj in objects:
        if (obj or {}).get("type") != "aut-num":
            continue
        aut_nums = _attr_values(obj, "aut-num")
        if not aut_nums:
            continue
        asn_id = aut_nums[0].strip().upper().lstrip("AS")
        if not asn_id.isdigit() or asn_id in seen:
            continue
        seen.add(asn_id)
        as_name = (_attr_values(obj, "as-name") or [""])[0]
        descr = " / ".join(_attr_values(obj, "descr"))[:200]
        org_handle = (_attr_values(obj, "org") or [""])[0]
        # Strong match: the hint appears in one of the identifying fields.
        blob = _normalize(f"{as_name} {descr} {org_handle}")
        quality = "strong" if hint_norm and hint_norm in blob else "weak"
        out.append({
            "asn": asn_id, "as_name": as_name, "descr": descr,
            "org_handle": org_handle, "source": _object_source(obj),
            "match_quality": quality,
        })
    # Strong matches first (they're what the operator wants); stable otherwise.
    out.sort(key=lambda r: (0 if r["match_quality"] == "strong" else 1, r["asn"]))
    return out


def _normalize(s: str) -> str:
    """Lowercase, drop non-alnum, collapse whitespace — for fuzzy org-name compare."""
    return re.sub(r"[^a-z0-9 ]+", " ", (s or "").lower()).strip()


# ── Network I/O (thin wrappers around the extractors) ─────────────────────
_SOURCES = ("RIPE", "RADB", "APNIC", "ARIN", "LACNIC", "AFRINIC")


async def asn_org_lookup(asn: str) -> dict:
    """Fetch the aut-num for `asn` from RIPE-DB and return the org record.

    Returns {} on any network / parse failure — attribution treats this as
    "no signal", never as an error that halts the verify pipeline.
    """
    num = str(asn or "").upper().lstrip("AS").strip()
    if not num.isdigit():
        return {}
    try:
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(
                _RIPE_SEARCH,
                params={
                    "query-string": f"AS{num}",
                    "type-filter": "aut-num",
                    "flags": "no-referenced",
                    "source": list(_SOURCES),
                },
                headers={"Accept": "application/json"},
                timeout=15,
            )
            if r.status_code != 200:
                return {}
            return extract_asn_org(r.json())
    except Exception:
        return {}


async def org_to_asns(name: str, *, limit: int = 25) -> list[dict]:
    """Free-text search RIPE-DB for aut-num objects whose text mentions `name`.

    The response can be noisy — the returned list scores each hit `strong`/`weak`
    based on whether the normalized org name literally appears in as-name / descr
    / org-handle. Trim to `limit`.
    """
    q = (name or "").strip()
    if not q:
        return []
    try:
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(
                _RIPE_SEARCH,
                params={
                    "query-string": q,
                    "type-filter": "aut-num",
                    "flags": "no-referenced",
                    "source": list(_SOURCES),
                },
                headers={"Accept": "application/json"},
                timeout=20,
            )
            if r.status_code != 200:
                return []
            return extract_asn_candidates(r.json(), org_hint=q)[:limit]
    except Exception:
        return []


def source_server() -> str:
    """The `source_server` tag Signal objects attach when we cite this source."""
    return "rest.db.ripe.net"


__all__ = [
    "asn_org_lookup", "org_to_asns", "source_server",
    "extract_asn_org", "extract_asn_candidates",
]
