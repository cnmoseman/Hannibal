"""Finding writeup library — render-time enrichment of remediation + description text.

A checked-in YAML (src/data/finding_writeups.yaml) of canned remediation/description text,
looked up by exact key to fill in fields a finding is MISSING when it's rendered into a report
or returned from the findings API. This NEVER mutates finding rows in the DB — it operates on a
copy at read time only, and the finding's own text always wins over the library.

Precedence, most-specific first: exact CVE id > nuclei template-id > category. The first tier
that matches answers; tiers are not merged. See the YAML header for the key layout.
"""
from __future__ import annotations

import logging
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

_LIB_PATH = Path(__file__).parent / "data" / "finding_writeups.yaml"

# Module-level cache, invalidated when the file's mtime changes (dev-friendly, cheap).
_cache: dict | None = None
_cache_mtime: float | None = None


def load() -> dict:
    """Parse the writeup library, cached and reloaded only when the file's mtime changes.
    Returns a dict with by_cve / by_template / by_category maps (missing maps default to {})."""
    global _cache, _cache_mtime
    try:
        mtime = _LIB_PATH.stat().st_mtime
    except OSError:
        return {"by_cve": {}, "by_template": {}, "by_category": {}}
    if _cache is not None and mtime == _cache_mtime:
        return _cache
    try:
        with open(_LIB_PATH, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as exc:
        log.warning("could not load finding writeup library: %s", exc)
        raw = {}
    _cache = {
        "by_cve": {str(k).upper(): v for k, v in (raw.get("by_cve") or {}).items()},
        "by_template": raw.get("by_template") or {},
        "by_category": raw.get("by_category") or {},
    }
    _cache_mtime = mtime
    return _cache


def _cve_ids(finding: dict) -> list[str]:
    """The finding's CVE ids as an upper-cased list, tolerating list / JSON-string / None."""
    raw = finding.get("cve_ids")
    if not raw:
        return []
    if isinstance(raw, str):
        import json
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(c).strip().upper() for c in raw if c]


def lookup(finding: dict) -> dict:
    """Look up canned text for a finding, most-specific tier wins (CVE > template > category).

    Returns {"remediation": str|None, "description": str|None, "source": str|None} where source
    is the tier that matched ("cve" / "template" / "category") or None. Does NOT merge tiers — the
    first tier with a match answers entirely."""
    lib = load()

    for cid in _cve_ids(finding):
        entry = lib["by_cve"].get(cid)
        if entry:
            return {"remediation": entry.get("remediation"),
                    "description": entry.get("description"), "source": "cve"}

    tmpl = (finding.get("unique_id_from_tool") or "").strip()
    if tmpl:
        entry = lib["by_template"].get(tmpl)
        if entry:
            return {"remediation": entry.get("remediation"),
                    "description": entry.get("description"), "source": "template"}

    cat = (finding.get("category") or finding.get("finding_type") or "").strip()
    if cat:
        entry = lib["by_category"].get(cat)
        if entry:
            return {"remediation": entry.get("remediation"),
                    "description": entry.get("description"), "source": "category"}

    return {"remediation": None, "description": None, "source": None}


def _empty(v) -> bool:
    return v is None or (isinstance(v, str) and not v.strip())


def enrich(finding: dict) -> dict:
    """Return a COPY of `finding` with remediation/description filled from the library ONLY where
    the finding's own value is empty/missing. The finding's own text always wins. When a field is
    filled from the library, the copy also gets remediation_source / description_source = "library"
    so provenance is preserved. Pure — no I/O beyond the cached load()."""
    out = dict(finding)
    canned = lookup(finding)
    for field in ("remediation", "description"):
        if _empty(out.get(field)) and canned.get(field):
            out[field] = canned[field]
            out[f"{field}_source"] = "library"
    return out
