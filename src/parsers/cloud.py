"""Cloud-pentest report parsers — ScoutSuite, Prowler (OCSF), CloudFox.

Each cloud resource surfaced by these tools becomes one Target of type
`cloud-resource`, with the resource identifier as the name (bucket ARN, IAM
role, SG id) so the operator can act on it. Severity flows from the tool's own
level. All three ship JSON so detection is content-based on unique top-level
keys.

- **ScoutSuite** finding shapes are consistent under
  `services.<svc>.findings` with a `level` (danger/warning/good) and `items`
  (resource pointers). ScoutSuite's JSON usually sits inside a `scoutsuite-*.js`
  file — a JS wrapper we strip if present.
- **Prowler** default output is JSON-OCSF v1.1.0 (list of `finding_info` records
  with `severity` and `resources[]`). Native JSON is deprecated; OCSF is what
  Prowler 4/5 ship. CSV variants aren't handled here — pentesters keep the
  JSON around because it holds the raw check IDs.
- **CloudFox** emits one JSON per command (`role-trusts`, `permissions`,
  `endpoints`, `secrets`...). We recognize the outer `command` + `results`
  wrapper and record every `results[]` row as a low-signal resource so the
  ranked table shows what was found without over-scoring.
"""
from __future__ import annotations

import json
from typing import Any

from src.parsers.common import Target


# ── ScoutSuite ────────────────────────────────────────────────────────────────
_SCOUT_LEVEL: dict[str, tuple[float, str]] = {
    "danger":  (25.0, "high"),
    "warning": (12.0, "medium"),
    "good":    ( 0.0, "info"),
}


def strip_js_wrapper(raw: bytes) -> bytes:
    """ScoutSuite ships `scoutsuite-report/scoutsuite-results/scoutsuite_results_*.js`
    whose contents are a JS assignment (`scoutsuite_results = { ... };`). Peel off the
    JS envelope so downstream `json.loads` can consume it."""
    text = raw.decode("utf-8", errors="replace").lstrip()
    # Common patterns: `scoutsuite_results = { ... };` or a plain JSON dict.
    if text.startswith(("scoutsuite_results", "aws_info", "azure_info", "gcp_info")):
        eq = text.find("=")
        if eq > 0:
            body = text[eq + 1:].strip()
            if body.endswith(";"):
                body = body[:-1].rstrip()
            return body.encode()
    return raw


def is_scoutsuite(parsed: Any) -> bool:
    if not isinstance(parsed, dict):
        return False
    # Distinctive top-level keys ScoutSuite emits.
    if "provider_code" in parsed and "services" in parsed:
        return True
    if "last_run" in parsed and "services" in parsed:
        return True
    return False


def parse_scoutsuite(parsed: dict, targets: list[Target], stats: dict) -> None:
    provider = str(parsed.get("provider_name") or parsed.get("provider_code") or "cloud").upper()
    services = parsed.get("services") or {}
    if not isinstance(services, dict):
        return
    by_resource: dict[str, Target] = {}
    total = danger = 0
    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        findings = svc.get("findings") or {}
        if not isinstance(findings, dict):
            continue
        for f_id, finding in findings.items():
            if not isinstance(finding, dict):
                continue
            level = str(finding.get("level") or "").lower()
            weight, band = _SCOUT_LEVEL.get(level, (0.5, "info"))
            if weight == 0:
                continue
            desc = str(finding.get("description") or f_id)
            items = finding.get("items") or []
            if not isinstance(items, list) or not items:
                # Aggregate finding without per-resource items — still record on the service.
                res_id = f"{provider}:{svc_name}"
                t = by_resource.setdefault(res_id,
                    Target(name=res_id, ttype="cloud-resource", node_id=res_id))
                t.add(f"ScoutSuite · {svc_name} · {desc} · {level}", weight, band)
                total += 1
                if level == "danger":
                    danger += 1
                    t.tag("cloud-danger")
                continue
            for item in items:
                res_id = str(item) if not isinstance(item, dict) else str(
                    item.get("id") or item.get("name") or item)
                res_id = f"{provider}:{svc_name}:{res_id}"[:180]
                t = by_resource.setdefault(res_id,
                    Target(name=res_id, ttype="cloud-resource", node_id=res_id))
                t.add(f"ScoutSuite · {desc} · {level}", weight, band)
                total += 1
                if level == "danger":
                    danger += 1
                    t.tag("cloud-danger")
    for t in by_resource.values():
        if t.reasons:
            targets.append(t)
    stats["scoutsuite_findings"] = stats.get("scoutsuite_findings", 0) + total
    stats["scoutsuite_danger"] = stats.get("scoutsuite_danger", 0) + danger


# ── Prowler (OCSF) ────────────────────────────────────────────────────────────
_OCSF_SEV: dict[str, tuple[float, str]] = {
    "critical":  (40.0, "critical"),
    "high":      (25.0, "high"),
    "medium":    (15.0, "medium"),
    "low":       ( 3.0, "low"),
    "informational": (0.5, "info"),
    "info":      ( 0.5, "info"),
}


def is_prowler_ocsf(parsed: Any) -> bool:
    """OCSF is a list of records that carry a `finding_info` object with a
    `title`/`uid`, or a `metadata.product.name` of "prowler". Detection stays
    tolerant across OCSF v1.1.0 vs v1.5.0 field renames."""
    if not isinstance(parsed, list) or not parsed:
        return False
    row = parsed[0]
    if not isinstance(row, dict):
        return False
    meta = row.get("metadata") or {}
    product = ((meta or {}).get("product") or {}) if isinstance(meta, dict) else {}
    if isinstance(product, dict) and "prowler" in str(product.get("name") or "").lower():
        return True
    return isinstance(row.get("finding_info"), dict) and "severity" in row


def parse_prowler(parsed: list, targets: list[Target], stats: dict) -> None:
    by_resource: dict[str, Target] = {}
    total = crit = 0
    for row in parsed:
        if not isinstance(row, dict):
            continue
        finding = row.get("finding_info") or {}
        sev = str(row.get("severity") or "").lower()
        # OCSF sometimes carries severity as a `status_detail`/`risk_level`.
        if not sev:
            sev = str(row.get("risk_level") or "").lower()
        weight, band = _OCSF_SEV.get(sev, (0.5, "info"))
        if weight == 0:
            continue
        title = str(finding.get("title") or row.get("title") or row.get("check_id") or "check")
        resources = row.get("resources") or []
        if not isinstance(resources, list) or not resources:
            resources = [{"uid": "unknown"}]
        for r in resources:
            if not isinstance(r, dict):
                r = {"uid": str(r)}
            rid = str(r.get("uid") or r.get("name") or r.get("id") or "unknown")[:180]
            key = f"AWS:{rid}"
            t = by_resource.setdefault(key,
                Target(name=key, ttype="cloud-resource", node_id=key))
            t.add(f"Prowler · {title} · {sev}", weight, band)
            total += 1
            if band == "critical":
                crit += 1
                t.tag("cloud-danger")
    for t in by_resource.values():
        if t.reasons:
            targets.append(t)
    stats["prowler_findings"] = stats.get("prowler_findings", 0) + total
    stats["prowler_critical"] = stats.get("prowler_critical", 0) + crit


# ── CloudFox ─────────────────────────────────────────────────────────────────
# Common CloudFox command names — used both to detect and to weight rows.
_CLOUDFOX_HIGH = {"role-trusts", "endpoints", "permissions", "secrets", "buckets",
                   "instances", "principals", "access-keys"}


def is_cloudfox(parsed: Any) -> bool:
    if not isinstance(parsed, dict):
        return False
    # Native CloudFox report wrapper.
    if "command" in parsed and "results" in parsed and isinstance(parsed["results"], list):
        return True
    # Common CloudFox tabular JSON: a list of rows with `Account`/`Region`/`Resource`.
    return False


def parse_cloudfox(parsed: dict, targets: list[Target], stats: dict) -> None:
    command = str(parsed.get("command") or "cloudfox")
    results = parsed.get("results") or []
    if not isinstance(results, list):
        return
    is_high = command.lower() in _CLOUDFOX_HIGH
    weight, band = (12.0, "medium") if is_high else (2.0, "low")
    total = 0
    for row in results:
        if not isinstance(row, dict):
            continue
        rid = str(row.get("Resource") or row.get("resource") or row.get("Name") or
                  row.get("Arn") or row.get("id") or "unknown")[:180]
        key = f"AWS:{rid}"
        t = Target(name=key, ttype="cloud-resource", node_id=key)
        t.add(f"CloudFox {command} · {rid}", weight, band)
        if is_high:
            t.tag("cloud-danger")
        targets.append(t)
        total += 1
    stats["cloudfox_rows"] = stats.get("cloudfox_rows", 0) + total


# ── secretsdump / DPAT-style cracked hashes ──────────────────────────────────
def is_secretsdump(raw: bytes) -> bool:
    """impacket secretsdump.py outputs one line per credential in the form
    `user:RID:LM:NT:::` or `user:aes256-cts-hmac-sha1-96:hex...`. Detect by
    checking the first ~20 lines for the canonical NT-hash pattern."""
    hits = 0
    for i, line in enumerate(raw.decode("utf-8", errors="replace").splitlines()):
        if i > 40:
            break
        parts = line.strip().split(":")
        # user:rid:lmhash:nthash:::
        if len(parts) >= 4 and len(parts[2]) == 32 and len(parts[3]) == 32:
            try:
                int(parts[2], 16); int(parts[3], 16)
                hits += 1
                if hits >= 2:
                    return True
            except ValueError:
                continue
    return False


def parse_secretsdump(raw: bytes, targets: list[Target], stats: dict) -> None:
    """One Target per account with a valid NT hash. Reasons flag empty-LM,
    empty-NT (LM = `aad3b435b51404eeaad3b435b51404ee` / NT = `31d6cfe...`),
    and identical hashes across accounts (password reuse candidates)."""
    EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
    EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"
    total = empty_pw = reuse = 0
    by_nt: dict[str, list[str]] = {}
    accounts: list[tuple[str, str]] = []          # (user, nt)

    for line in raw.decode("utf-8", errors="replace").splitlines():
        parts = line.strip().split(":")
        if len(parts) < 4:
            continue
        user = parts[0]
        lm, nt = parts[2], parts[3]
        if len(lm) != 32 or len(nt) != 32:
            continue
        try:
            int(lm, 16); int(nt, 16)
        except ValueError:
            continue
        accounts.append((user, nt))
        by_nt.setdefault(nt, []).append(user)
        total += 1

    for user, nt in accounts:
        t = Target(name=user, ttype="user", node_id=user)
        if nt == EMPTY_NT:
            # Weight 40 = shared "critical" band — an empty-password account is a free
            # foothold and should rank alongside bloodhound tier-0 findings, not below.
            t.add("Empty password — NT hash equals empty-string hash", 40, "critical")
            t.tag("password-empty")
            empty_pw += 1
        else:
            t.add(f"NT hash captured — {nt[:8]}…", 10, "medium")
            t.tag("cred-cracked")
        others = [u for u in by_nt[nt] if u != user]
        if others and nt != EMPTY_NT:
            head = ", ".join(others[:3])
            more = "…" if len(others) > 3 else ""
            t.add(f"Password reuse — same NT hash as: {head}{more}", 15, "high")
            t.tag("password-reuse")
            reuse += 1
        targets.append(t)

    stats["secretsdump_accounts"] = stats.get("secretsdump_accounts", 0) + total
    stats["secretsdump_empty_password"] = stats.get("secretsdump_empty_password", 0) + empty_pw
    stats["secretsdump_reuse_matches"] = stats.get("secretsdump_reuse_matches", 0) + reuse
