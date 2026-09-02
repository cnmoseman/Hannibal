"""GitLeaks JSON output parser — exposed-secret findings → ranked targets.

Reads the output of `gitleaks dir|git|detect ... -f json`: a JSON array, one
object per leak with keys `RuleID`, `Description`, `File`, `StartLine`, `Secret`,
`Match`, `Fingerprint`, `Commit`, `Author`, … . Each *file* that carries one or
more leaks becomes a Target of type `secret`, tagged `cleartext-cred` so the
shared ATT&CK mapper labels it T1552.001 (Unsecured Credentials: Credentials In
Files). Each leak is one reason, located at `File:StartLine`.

SECRET REDACTION — the single highest-risk requirement. gitleaks embeds the raw
`Secret`/`Match` verbatim in its JSON. This parser REDACTS every credential
(model: webscan.secret_scan.redact) BEFORE it enters a Target reason, and never
copies the raw value anywhere. Only a masked sample (prefix…suffix + length) and
the RuleID / File:Line location are retained, so nothing downstream — a finding's
evidence, the DB, a report, or the Command-Post sync — ever receives the cleartext
credential.
"""
from __future__ import annotations

from typing import Any

from src.parsers.common import Target, load_json


def _redact(secret: str) -> str:
    """Mask a matched secret so it stays identifiable but is never disclosed.

    Local copy of the webscan.secret_scan.redact contract (kept here so the
    parser package does not import the webscan/http stack). A short value shows
    only its first and last character; a longer one shows a 4-char head, a
    3-char tail, and its length — never the middle."""
    s = (secret or "").strip()
    if not s:
        return "…"
    if len(s) <= 10:
        return (s[0] + "…" + s[-1]) if len(s) > 2 else "…"
    return f"{s[:4]}…{s[-3:]} ({len(s)} chars)"


def _get(d: dict, *keys: str) -> Any:
    """Case-insensitive lookup — gitleaks emits PascalCase keys (RuleID, File)."""
    if not isinstance(d, dict):
        return None
    lowered = {str(k).lower(): v for k, v in d.items()}
    for key in keys:
        val = lowered.get(key.lower())
        if val is not None:
            return val
    return None


def is_gitleaks(raw: bytes) -> bool:
    """True if `raw` decodes to a gitleaks -f json report.

    Shape: a JSON array whose objects carry `RuleID` + `File` and at least one of
    `Fingerprint` / `Secret`. An empty array (a clean scan) is not identifiable as
    gitleaks and returns False — there is nothing to ingest anyway."""
    parsed = load_json(raw)
    if not isinstance(parsed, list) or not parsed:
        return False
    first = parsed[0]
    if not isinstance(first, dict):
        return False
    keys = {str(k).lower() for k in first.keys()}
    return "ruleid" in keys and "file" in keys and ("fingerprint" in keys or "secret" in keys)


def parse_gitleaks(raw: bytes, targets: list[Target], stats: dict) -> None:
    """Fold gitleaks -f json leaks into `targets`, one Target per leaking file.

    The raw Secret/Match are redacted before any value is stored in a reason."""
    parsed = load_json(raw)
    if not isinstance(parsed, list):
        return

    by_file: dict[str, Target] = {}
    total = 0

    for obj in parsed:
        if not isinstance(obj, dict):
            continue
        rule = str(_get(obj, "RuleID") or "").strip()
        file = str(_get(obj, "File") or "").strip()
        if not (rule or file):
            continue
        file = file or "(unknown file)"
        desc = str(_get(obj, "Description") or "").strip()
        start_line = _get(obj, "StartLine")
        try:
            line = int(start_line)
        except (TypeError, ValueError):
            line = 0
        # REDACT before the value can reach a reason / evidence / the DB / a report.
        raw_secret = _get(obj, "Secret")
        if raw_secret is None:
            raw_secret = _get(obj, "Match")
        sample = _redact(str(raw_secret) if raw_secret is not None else "")

        loc = f"{file}:{line}" if line else file
        t = by_file.get(file)
        if t is None:
            t = Target(name=file, ttype="secret", node_id=file)
            by_file[file] = t

        head = rule or "secret"
        parts = [head]
        if desc and desc.lower() != rule.lower():
            parts.append(desc)
        reason = " · ".join(parts) + f" @ {loc} — secret {sample}"
        t.add(reason, 25.0, "high")
        t.tag("cleartext-cred")
        total += 1

    for f, t in by_file.items():
        if t.reasons:
            targets.append(t)

    stats["gitleaks_findings"] = stats.get("gitleaks_findings", 0) + total
    stats["gitleaks_files"] = stats.get("gitleaks_files", 0) + len(by_file)
