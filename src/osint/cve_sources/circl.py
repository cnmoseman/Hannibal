"""CIRCL Vulnerability-Lookup known-exploited SIGNAL adapter (opt-in, live-only).

CIRCL's Vulnerability-Lookup (https://vulnerability.circl.lu) aggregates several
known-exploited-vulnerability catalogues behind one endpoint: CISA KEV, ENISA's EU list,
Shadowserver honeypot reports, Previdian, SiberKapan, and CIRCL's own. For CVEs already found by
the discovery providers, this overlay asks which of those catalogues list each one as exploited,
and sets:

  * ``exploited=True`` when any catalogue entry has ``status.exploited``;
  * ``kev=True`` when CISA KEV is among them (``kev`` keeps meaning CISA KEV everywhere);
  * ``exploited_by``: the catalogue names, lower-cased and sorted, so a reader can see WHO says
    it is exploited (a honeypot report is weaker evidence than CISA KEV).

It cannot DISCOVER CVEs (the API has no product/version search), so it is a SignalSource only.

Rate limits are tight (20 req/min anonymous, 40 with a free key sent as ``X-API-KEY``), so:
one ``GET /api/kev`` per 100 ids; a per-id TTL cache (hits AND misses) so a funnel looking up
many products doesn't re-ask; and on HTTP 429 a cool-down (``Retry-After``) during which no call
is made. Transport failures are not cached. Live-only like CVE Crowd: never persisted to the
offline mirror. Returns ``{}`` on any failure (never raises). Off unless
``config.osint.circl_signals`` is true (see registry._circl_enabled).
"""
from __future__ import annotations

import re
import time
from typing import Optional

import httpx

from src.osint import audit_exec

_URL = "https://vulnerability.circl.lu/api/kev"
_TIMEOUT = httpx.Timeout(15.0)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{3,}$", re.I)
_BATCH = 100                     # the API's documented vuln_ids cap per request
_PER_PAGE = 1000                 # documented max; 100 ids x a handful of catalogues fits one page
_TTL = 6 * 3600                  # catalogue listings change slowly; misses are cached too
_DEFAULT_COOLDOWN = 60.0
_CISA = "cisa-kev"

_cache: dict[str, tuple[float, Optional[dict]]] = {}   # id -> (stored_at, overlay | None)
_cooldown_until = 0.0


def _reset_state() -> None:
    """Clear the cache and any rate-limit cool-down (tests)."""
    global _cooldown_until
    _cache.clear()
    _cooldown_until = 0.0


def _copy(overlay: dict) -> dict:
    """A caller-owned copy: the cached ``exploited_by`` list must never be mutated through it."""
    c = dict(overlay)
    if "exploited_by" in c:
        c["exploited_by"] = list(c["exploited_by"])
    return c


def _retry_after(resp) -> float:
    try:
        return max(1.0, float((getattr(resp, "headers", None) or {}).get("Retry-After")))
    except (TypeError, ValueError):
        return _DEFAULT_COOLDOWN


def _overlays(data, wanted: set[str]) -> Optional[dict]:
    """Fold the KEV entries for ``wanted`` into {id: overlay}. None when the body isn't the
    documented ``{"data": [...]}`` shape (so the caller treats it as a failure, not as "none
    exploited", and caches nothing). Malformed rows inside a good body are skipped."""
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None
    out: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        vuln = row.get("vulnerability")
        cid = str((vuln or {}).get("vulnId") if isinstance(vuln, dict) else "").strip().upper()
        status = row.get("status")
        if cid not in wanted or not (isinstance(status, dict) and status.get("exploited") is True):
            continue
        cur = out.setdefault(cid, {"exploited": True, "exploited_by": []})
        evidence = row.get("evidence")
        for ev in evidence if isinstance(evidence, list) else []:
            name = str((ev or {}).get("source") or "").strip().lower() if isinstance(ev, dict) else ""
            if name and name not in cur["exploited_by"]:
                cur["exploited_by"].append(name)
    for cur in out.values():
        cur["exploited_by"].sort()
        if _CISA in cur["exploited_by"]:
            cur["kev"] = True
        if not cur["exploited_by"]:
            del cur["exploited_by"]
    return out


async def enrich(cve_ids, *, client: httpx.AsyncClient, api_key: Optional[str] = None) -> dict:
    """Overlay exploited / kev / exploited_by for any of ``cve_ids`` CIRCL's catalogues list."""
    global _cooldown_until
    wanted = {str(c).strip().upper() for c in (cve_ids or []) if _CVE_RE.match(str(c).strip())}
    if not wanted:
        return {}
    now = time.monotonic()
    out: dict = {}
    todo: list[str] = []
    for cid in sorted(wanted):
        hit = _cache.get(cid)
        if hit and now - hit[0] < _TTL:
            if hit[1]:
                out[cid] = _copy(hit[1])
        else:
            todo.append(cid)
    headers = {"Accept": "application/json"}
    if api_key:
        headers["X-API-KEY"] = api_key
    for i in range(0, len(todo), _BATCH):
        if time.monotonic() < _cooldown_until:
            break                                    # rate-limited: serve what we have
        chunk = todo[i:i + _BATCH]
        try:
            await audit_exec.record_api_call("circl", _URL, target=chunk[0])
            r = await client.get(_URL, params={"vuln_ids": ",".join(chunk), "per_page": _PER_PAGE},
                                 headers=headers, timeout=_TIMEOUT)
            if r.status_code == 429:
                _cooldown_until = time.monotonic() + _retry_after(r)
                break
            if r.status_code != 200:
                break
            body = r.json()
            found = _overlays(body, set(chunk))
            # A truncated page (more entries than one page holds) could hide a hit past page 1,
            # so this batch's misses must not be cached as "not exploited".
            meta = body.get("metadata") if isinstance(body, dict) else None
            total = meta.get("count") if isinstance(meta, dict) else None
            truncated = isinstance(total, int) and total > len(body.get("data") or [])
        except Exception:
            break                                    # never raise; failures are not cached
        if found is None:
            break                                    # unexpected body shape: don't cache it
        stamp = time.monotonic()
        for cid in chunk:
            if cid in found or not truncated:
                _cache[cid] = (stamp, found.get(cid))
            if cid in found:
                out[cid] = _copy(found[cid])
    return out
