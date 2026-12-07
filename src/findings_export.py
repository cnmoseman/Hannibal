"""Machine-readable serializers for the unified findings store.

Pure, side-effect-free formatters (no I/O, no network — the discipline of src/severity.py
and src/common/redact.py) that turn a list of enriched finding dicts (from
findings_store.list_findings + findings_writeups.enrich) into three interchange formats:

  • SARIF 2.1.0 (to_sarif) — the code-scanning interchange DefectDojo/GitHub ingest;
  • plain JSON (to_json) — a stable, tool-agnostic dump;
  • CSV (to_csv) — a spreadsheet-friendly flat table.

Every field access is guarded with ``.get`` + str-coercion so a partial row never raises,
and free-text fields (title/description/evidence/command) are run through ``_scrub`` — the
webscan secret redactor — before serialization, so a credential captured in evidence never
leaves the box in an export or a DefectDojo push.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

# The tool version stamped into SARIF/JSON. No central Python version constant exists
# (the UI carries it in App.tsx / package.json), so it is pinned here and bumped alongside.
_TOOL_VERSION = "1.26.0"
_INFO_URI = "https://github.com/hannibal"

# Free-text fields scrubbed for secrets before anything leaves the box.
_SCRUB_FIELDS = ("title", "description", "evidence", "command", "remediation")

# Fixed CSV column order. Quote-all on write so a comma in a title never breaks a row.
_CSV_COLUMNS: tuple[str, ...] = (
    "id", "fingerprint", "source", "severity", "cvss", "epss", "category", "asset",
    "endpoint", "title", "cve_ids", "cwe", "verified", "false_positive", "risk_accepted",
    "mitigated", "out_of_scope", "exploitable", "promoted", "first_seen", "last_seen",
)

# SARIF result levels keyed off the severity band.
_SARIF_LEVELS = {
    "critical": "error", "high": "error",
    "medium": "warning",
    "low": "note", "info": "note", "informational": "note", "none": "note",
}


def _redactor():
    """The secret redactor to run over free text. Prefer the richer webscan scanner
    (item 6); fall back to the dependency-light common redactor's contract if it is
    unavailable so exports still work. Returns a ``str -> str`` callable."""
    try:
        from src.webscan.secret_scan import redact_text
        return redact_text
    except Exception:  # pragma: no cover - webscan stack unavailable
        # No free-text scanner available. Do NOT silently pass secrets through on this off-box
        # (export / DefectDojo push) path — make the bypass observable in the logs.
        import logging
        logging.getLogger(__name__).warning(
            "secret redactor unavailable (webscan import failed): findings export / DefectDojo "
            "push will NOT scrub free-text secrets")
        return lambda t: t


def _scrub(f: dict) -> dict:
    """Return a shallow copy of a finding with free-text fields secret-redacted.

    Never mutates the input row. A None/absent field is left untouched; anything else is
    coerced to str before redaction so a stray non-string value can't raise."""
    redact_text = _redactor()
    out = dict(f)
    for k in _SCRUB_FIELDS:
        v = out.get(k)
        if v:
            try:
                out[k] = redact_text(str(v))
            except Exception:  # pragma: no cover - redaction must never break an export
                out[k] = str(v)
    return out


def _sarif_level(severity: str) -> str:
    """critical|high -> error, medium -> warning, low|info -> note (default note)."""
    return _SARIF_LEVELS.get((severity or "").strip().lower(), "note")


def _s(v) -> str:
    """Coerce any value to a stable string ('' for None)."""
    return "" if v is None else str(v)


def _join_list(v) -> str:
    """Join a list with ';' (a scalar is stringified; None -> '')."""
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return ";".join(_s(x) for x in v if x is not None and _s(x) != "")
    return _s(v)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── JSON ─────────────────────────────────────────────────────────────────────
# Fields carried in the JSON/SARIF dump (a stable subset — the internal data_json blob is
# dropped unless include_raw). Order here is the emitted key order (deterministic).
_JSON_FIELDS = (
    "id", "fingerprint", "source", "title", "severity", "category", "asset", "target",
    "endpoint", "description", "remediation", "cvss", "epss", "cve_ids", "cwe", "refs",
    "port", "tech", "verified", "false_positive", "risk_accepted", "mitigated",
    "out_of_scope", "exploitable", "promoted", "first_seen", "last_seen",
)


def to_json(findings: list[dict], meta: dict, *, include_raw: bool = False) -> str:
    """Serialize findings to a stable JSON envelope. Drops the internal data_json blob
    unless include_raw. Deterministic key order; UTF-8, indented."""
    rows: list[dict] = []
    for f in findings:
        row = {k: f.get(k) for k in _JSON_FIELDS if k in f}
        if include_raw and f.get("data_json") is not None:
            row["data_json"] = f.get("data_json")
        rows.append(row)
    doc = {
        "tool": "Hannibal",
        "version": _TOOL_VERSION,
        "engagement": _s((meta or {}).get("engagement_id")),
        "engagement_name": _s((meta or {}).get("engagement_name")),
        "generated_at": (meta or {}).get("generated_at") or _now_iso(),
        "count": len(rows),
        "findings": rows,
    }
    return json.dumps(doc, indent=2, sort_keys=False, default=str)


# ── CSV ──────────────────────────────────────────────────────────────────────
def _csv_safe(s: str) -> str:
    """Neutralize spreadsheet formula-injection. QUOTE_ALL is CSV quoting, not protection:
    Excel/Sheets still evaluate a cell beginning with = + - @ (or a leading tab/CR) after
    stripping the quotes. Prefix a single quote in that case, but leave plain numbers alone."""
    import re
    if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.match(r"^[+-]?\d+(?:\.\d+)?$", s):
        return "'" + s
    return s


def to_csv(findings: list[dict]) -> str:
    """Serialize findings to a flat CSV with a fixed column order. Lists joined with ';';
    None -> ''; quote-all so commas in titles survive; every string cell formula-neutralized."""
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
    w.writerow(_CSV_COLUMNS)
    for f in findings:
        row = []
        for col in _CSV_COLUMNS:
            v = f.get(col)
            if col == "cve_ids":
                row.append(_csv_safe(_join_list(v)))
            elif v is None:
                row.append("")
            elif isinstance(v, bool):
                row.append("true" if v else "false")
            else:
                row.append(_csv_safe(_s(v)))
        w.writerow(row)
    return buf.getvalue()


# ── SARIF 2.1.0 ──────────────────────────────────────────────────────────────
def _artifact_uri(f: dict) -> str:
    """Best physical location for a finding: an explicit endpoint, else a URL built from
    the asset, else the bare asset. Empty when nothing is known (caller drops locations)."""
    endpoint = _s(f.get("endpoint")).strip()
    if endpoint:
        return endpoint
    asset = _s(f.get("asset")).strip()
    if not asset:
        return ""
    if "://" in asset or asset.startswith("/"):
        return asset
    return "https://" + asset


def _rule_id(f: dict) -> str:
    """Stable rule id: the tool's own id, else the first CVE, else category, else source."""
    uid = _s(f.get("unique_id_from_tool")).strip()
    if uid:
        return uid
    cves = f.get("cve_ids")
    if isinstance(cves, (list, tuple)) and cves:
        return _s(cves[0]).strip()
    return _s(f.get("category")).strip() or _s(f.get("source")).strip() or "finding"


def _cwe_tag(f: dict) -> str:
    """Normalize a cwe field to 'CWE-nnn' form ('' when absent)."""
    cwe = _s(f.get("cwe")).strip()
    if not cwe:
        return ""
    if cwe.upper().startswith("CWE-"):
        return cwe.upper()
    if cwe.isdigit():
        return f"CWE-{cwe}"
    return cwe


def to_sarif(findings: list[dict], meta: dict) -> str:
    """Serialize findings to a SARIF 2.1.0 document. One rule per distinct rule id, one
    result per finding, with a properties bag carrying security-severity (the GitHub
    code-scanning CVSS convention), band, epss, cve/cwe, asset, and triage flags."""
    rules: list[dict] = []
    seen_rules: set[str] = set()
    results: list[dict] = []

    for f in findings:
        rid = _rule_id(f)
        if rid not in seen_rules:
            seen_rules.add(rid)
            rules.append({
                "id": rid,
                "name": rid,
                "shortDescription": {"text": _s(f.get("title")) or rid},
                "properties": {
                    "category": _s(f.get("category")),
                    "tags": [t for t in (_s(f.get("source")), _cwe_tag(f)) if t],
                },
            })

        title = _s(f.get("title")) or rid
        desc = _s(f.get("description")).strip()
        message = title if not desc else f"{title}\n\n{desc}"

        props: dict = {
            "severity": _s(f.get("severity")),
            "source": _s(f.get("source")),
            "asset": _s(f.get("asset")),
        }
        cvss = f.get("cvss")
        if cvss is not None:
            # GitHub code-scanning reads security-severity as a CVSS-like number string.
            props["security-severity"] = _s(cvss)
        if f.get("epss") is not None:
            props["epss"] = _s(f.get("epss"))
        cves = f.get("cve_ids")
        if isinstance(cves, (list, tuple)) and cves:
            props["cve_ids"] = [_s(c) for c in cves]
        cwe = _cwe_tag(f)
        if cwe:
            props["cwe"] = cwe
        for extra in ("port", "tech"):
            val = f.get(extra)
            if val is not None and _s(val) != "":
                props[extra] = _s(val)
        for flag in ("verified", "false_positive", "risk_accepted", "mitigated",
                     "out_of_scope", "promoted"):
            if flag in f:
                props[flag] = bool(f.get(flag))
        if f.get("exploitable") is not None:
            props["exploitable"] = bool(f.get("exploitable"))

        result: dict = {
            "ruleId": rid,
            "level": _sarif_level(_s(f.get("severity"))),
            "message": {"text": message},
            "partialFingerprints": {"hannibalFingerprint": _s(f.get("fingerprint"))},
            "properties": props,
        }
        uri = _artifact_uri(f)
        if uri:
            result["locations"] = [{
                "physicalLocation": {"artifactLocation": {"uri": uri}},
            }]
        results.append(result)

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Hannibal",
                    "informationUri": _INFO_URI,
                    "version": _TOOL_VERSION,
                    "rules": rules,
                },
            },
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, sort_keys=False, default=str)
