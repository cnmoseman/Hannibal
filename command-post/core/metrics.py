"""Engagement metrics — the numbers a red-team lead and an exec actually want.

Pure, stdlib-only: given the reconciled findings and the pushed command log for an
engagement, compute the KPI scorecard, severity mix, MITRE ATT&CK kill-chain
coverage, top blast-radius assets, tool/source mix, CVE/KEV exposure, operator
contribution, and command tempo. The dashboard is a thin renderer over this dict.

Metric selection is grounded in red-team reporting practice: executives want
business-risk indicators (KEV = actively exploited, blast radius, RAG severity),
leads want ATT&CK technique/tactic diversity and operational tempo — not raw counts.
"""

from __future__ import annotations

from collections import Counter
from typing import Iterable

# MITRE ATT&CK Enterprise tactics in kill-chain order.
TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]
_TACTIC_ORDER = {t: i for i, t in enumerate(TACTICS)}

# Technique id -> (short name, primary tactic). Covers the common offensive set; an
# unknown id folds into "Other" so a new technique never breaks the chart.
ATTACK = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1590": ("Gather Victim Network Info", "Reconnaissance"),
    "T1592": ("Gather Victim Host Info", "Reconnaissance"),
    "T1589": ("Gather Victim Identity Info", "Reconnaissance"),
    "T1596": ("Search Open Technical Databases", "Reconnaissance"),
    "T1598": ("Phishing for Information", "Reconnaissance"),
    "T1583": ("Acquire Infrastructure", "Resource Development"),
    "T1587": ("Develop Capabilities", "Resource Development"),
    "T1588": ("Obtain Capabilities", "Resource Development"),
    "T1190": ("Exploit Public-Facing App", "Initial Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1566": ("Phishing", "Initial Access"),
    "T1195": ("Supply Chain Compromise", "Initial Access"),
    "T1059": ("Command & Scripting Interpreter", "Execution"),
    "T1203": ("Exploitation for Client Execution", "Execution"),
    "T1053": ("Scheduled Task/Job", "Execution"),
    "T1547": ("Boot/Logon Autostart", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1505": ("Server Software Component", "Persistence"),
    "T1068": ("Exploitation for Priv Esc", "Privilege Escalation"),
    "T1548": ("Abuse Elevation Control", "Privilege Escalation"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Info", "Defense Evasion"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1555": ("Credentials from Password Stores", "Credential Access"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1210": ("Exploitation of Remote Services", "Lateral Movement"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1570": ("Lateral Tool Transfer", "Lateral Movement"),
    "T1213": ("Data from Info Repositories", "Collection"),
    "T1005": ("Data from Local System", "Collection"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1041": ("Exfiltration Over C2", "Exfiltration"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
}

SEV_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
_SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}


def _sev(v) -> str:
    # Coerce anything non-canonical (e.g. "moderate", "crit") to "unknown" so it
    # still shows in the severity ring instead of silently dropping out of the mix
    # while the center total keeps counting it.
    s = (v or "unknown").lower()
    return s if s in _SEV_RANK else "unknown"


def _worst(sevs: Iterable[str]) -> str:
    best = min((_SEV_RANK.get(_sev(s), 99) for s in sevs), default=99)
    return SEV_ORDER[best] if best < len(SEV_ORDER) else "unknown"


def _day(ts: str) -> str:
    return (ts or "")[:10]


def compute_metrics(findings: list[dict], commands: list[dict], *,
                    assignments: list[dict] | None = None,
                    presence: list[dict] | None = None,
                    engagement_id: str = "", audit_ok: bool | None = None,
                    audit_state: str | None = None) -> dict:
    """Build the full metrics dict from reconciled findings + the command log.

    findings: dicts with severity, asset, source, reported_by[], promoted, data{}
              (data may carry technique, cvss, cve_ids[], kev, created_at).
    commands: dicts with agent_name, exit_code, blocked, ts, reported_by[].
    assignments: dicts with operator_id, target_type (host/ip/cve/asset),
              target_value, status. Used only to annotate assets with who's on them
              (Phase 3 coverage) — never to gate or mutate anything.
    """
    # ── severity ──────────────────────────────────────────────────────────────
    sev_ct = Counter(_sev(f.get("severity")) for f in findings)
    severity = [{"name": s, "count": sev_ct[s]} for s in SEV_ORDER if sev_ct.get(s)]
    crit_high = sev_ct.get("critical", 0) + sev_ct.get("high", 0)

    # ── ATT&CK kill-chain coverage ────────────────────────────────────────────
    tac_tech: dict[str, set] = {}
    tech_ids: set[str] = set()
    for f in findings:
        tid = (f.get("data") or {}).get("technique") or ""
        tid = str(tid).strip().upper()
        if not tid:
            continue
        tech_ids.add(tid)
        tactic = ATTACK.get(tid, (tid, "Other"))[1]
        tac_tech.setdefault(tactic, set()).add(tid)
    attack = []
    for t in tac_tech:
        techs = sorted(tac_tech[t], key=lambda x: ATTACK.get(x, (x,))[0])
        attack.append({
            "tactic": t, "order": _TACTIC_ORDER.get(t, 99),
            "techniques": techs,  # techniques + labels stay parallel (same sort)
            "labels": [ATTACK.get(x, (x, ""))[0] for x in techs],
            "count": len(techs),
        })
    attack.sort(key=lambda a: a["order"])

    # ── top blast-radius assets ───────────────────────────────────────────────
    asgs = assignments or []
    # Only build the CVE→asset index when a cve-typed assignment will actually consume
    # it — on the common metrics refresh (no assignments) this per-finding work is skipped.
    _want_cve_map = any((a.get("target_type") or "").strip().lower() == "cve" for a in asgs)
    by_asset: dict[str, list] = {}
    asset_cves: dict[str, set[str]] = {}   # asset -> the CVE ids seen on it
    for f in findings:
        a = f.get("asset") or "(unattributed)"
        by_asset.setdefault(a, []).append(_sev(f.get("severity")))
        if not _want_cve_map:
            continue
        ids = (f.get("data") or {}).get("cve_ids") or []
        if isinstance(ids, str):
            ids = [ids]
        for cid in ids:
            if cid:
                asset_cves.setdefault(a, set()).add(str(cid).strip().upper())

    # ── assignment coverage (Phase 3): map each assignment onto the asset(s) it
    #    touches so the dashboard can badge "who's on 1.1.1.1". host/ip/asset match
    #    the asset name (case-insensitive); a cve assignment lands on every asset
    #    carrying that CVE. Matching is annotation-only — it never gates a push.
    _norm_assets: dict[str, list] = {}   # normalized name -> every asset key sharing it
    for a in by_asset:
        _norm_assets.setdefault(a.strip().lower(), []).append(a)
    asset_ops: dict[str, set[str]] = {}
    for asg in asgs:
        op = asg.get("operator_id") or ""
        ttype = (asg.get("target_type") or "").strip().lower()
        tval = (asg.get("target_value") or "").strip()
        if not op or not tval:
            continue
        if ttype == "cve":
            cve = tval.upper()
            for a, cves in asset_cves.items():
                if cve in cves:
                    asset_ops.setdefault(a, set()).add(op)
        else:  # host | ip | asset -> badge EVERY asset that normalizes to the target
            for a in _norm_assets.get(tval.lower(), ()):
                asset_ops.setdefault(a, set()).add(op)

    top_assets = sorted(
        ({"asset": a, "count": len(sv), "worst": _worst(sv),
          "operators": sorted(asset_ops.get(a, ()))} for a, sv in by_asset.items()),
        key=lambda r: (-r["count"], _SEV_RANK.get(r["worst"], 99)))[:8]

    # who's-on-what, grouped per operator; + the gaps a lead cares about (critical/
    # high assets with nobody on them). Named assets only — "(unattributed)" is not
    # a real, assignable target.
    _ASG_STATUS = {"assigned", "in_progress", "done"}
    by_op: dict[str, list] = {}
    for asg in asgs:
        op = asg.get("operator_id") or ""
        tval = (asg.get("target_value") or "").strip()
        if not op or not tval:   # skip blank targets too (matches the badging loop)
            continue
        st = (asg.get("status") or "assigned").lower()
        by_op.setdefault(op, []).append({
            "type": (asg.get("target_type") or "").strip().lower(),
            "value": tval,
            "status": st if st in _ASG_STATUS else "assigned",
        })
    coverage_ops = []
    for op, items in by_op.items():
        items = sorted(items, key=lambda t: (t["value"], t["type"]))
        coverage_ops.append({
            "operator": op, "targets": items, "total": len(items),
            "done": sum(1 for t in items if t["status"] == "done"),
        })
    coverage_ops.sort(key=lambda r: (-r["total"], r["operator"]))
    unassigned = sorted(
        ({"asset": a, "count": len(sv), "worst": _worst(sv)}
         for a, sv in by_asset.items()
         if a != "(unattributed)" and _worst(sv) in ("critical", "high")
         and not asset_ops.get(a)),
        key=lambda r: (_SEV_RANK.get(r["worst"], 99), -r["count"]))[:8]
    # "X/Y assets covered" spans the whole assignable universe, normalized so case/space
    # variants collapse: every NAMED asset with findings, PLUS any host/ip/asset an
    # assignment targets directly (a lead can assign a target before it is ever scanned,
    # and that assigned-but-unscanned work must still read as covered). "(unattributed)"
    # is not assignable, so it is excluded from both sides.
    universe: set[str] = {a.strip().lower() for a in by_asset if a != "(unattributed)"}
    covered: set[str] = {a.strip().lower() for a in by_asset
                         if a != "(unattributed)" and asset_ops.get(a)}
    for asg in asgs:
        op = asg.get("operator_id") or ""
        ttype = (asg.get("target_type") or "").strip().lower()
        tval = (asg.get("target_value") or "").strip()
        if not op or not tval or ttype == "cve":
            continue  # cve assignments name no asset; they only badge existing findings
        universe.add(tval.lower())
        covered.add(tval.lower())   # a directly-targeted asset is covered by definition
    coverage = {
        "by_operator": coverage_ops,
        "unassigned_priority": unassigned,
        "assigned_assets": len(covered),
        "total_assets": len(universe),
    }

    # ── tool / source mix ─────────────────────────────────────────────────────
    tool_ct = Counter((f.get("source") or "unknown") for f in findings)
    by_tool = [{"tool": t, "count": n} for t, n in tool_ct.most_common(10)]

    # ── CVE / KEV exposure ────────────────────────────────────────────────────
    cve_ids: set[str] = set()
    # KEV is a property of a CVE, not of a finding: one known-exploited CVE seen on
    # three assets is still ONE known-exploited CVE. Counting kev per finding made the
    # scorecard internally inconsistent ("1 CVE, 3 known-exploited"). Track the set of
    # KEV CVE ids on the SAME normalized (strip+upper) identity the count de-dups on —
    # a CVE is KEV if ANY finding carrying it is marked kev — then kev is its size.
    kev_ids: set[str] = set()
    cve_rows = []
    for f in findings:
        d = f.get("data") or {}
        ids = d.get("cve_ids") or []
        if isinstance(ids, str):
            ids = [ids]
        is_kev = bool(d.get("kev"))
        for cid in ids:
            # Normalize identity (strip + upper) so a mixed-case duplicate of the same
            # CVE is not double-counted — the same rule assignment coverage matching
            # uses, so the CVE count and the cve-typed badge agree on identity.
            cu = str(cid).strip().upper()
            if not cu:
                continue
            if is_kev:
                kev_ids.add(cu)  # any KEV occurrence marks the CVE known-exploited
            if cu not in cve_ids:
                cve_ids.add(cu)
                cve_rows.append({"id": cu, "sev": _sev(f.get("severity")), "kev": False})
    # A top row is KEV if any occurrence of that CVE was KEV — stamp from the id set so a
    # non-KEV first occurrence followed by a KEV one still reads as known-exploited.
    for r in cve_rows:
        r["kev"] = r["id"] in kev_ids
    cve_rows.sort(key=lambda r: (not r["kev"], _SEV_RANK.get(r["sev"], 99), r["id"]))
    cve = {"count": len(cve_ids), "kev": len(kev_ids), "top": cve_rows[:8]}

    # ── exploitability triage (operator-marked in Hannibal: True/False/unassessed) ─
    ex_yes = sum(1 for f in findings if (f.get("data") or {}).get("exploitable") is True)
    ex_no = sum(1 for f in findings if (f.get("data") or {}).get("exploitable") is False)
    exploitability = {"exploitable": ex_yes, "not_exploitable": ex_no,
                      "unassessed": len(findings) - ex_yes - ex_no}

    # ── operator contribution (findings; commands aren't operator-attributed) ──
    op_find: Counter = Counter()
    for f in findings:
        for op in (f.get("reported_by") or []):
            op_find[op] += 1
    operators = sorted(({"id": o, "findings": n} for o, n in op_find.items()),
                       key=lambda r: (-r["findings"], r["id"]))

    # ── command tempo ─────────────────────────────────────────────────────────
    cmd_total = len(commands)
    # Trust the `blocked` flag the ingest path already computed (app.activity derives it
    # from exit_code once, at /v1/activity) — a single source of truth, so the tempo can
    # never drift from what was recorded.
    cmd_blocked = sum(1 for c in commands if c.get("blocked"))
    cmd_ok = cmd_total - cmd_blocked
    cmd_by_agent = Counter((c.get("agent_name") or "unknown") for c in commands)
    commands_m = {
        "total": cmd_total, "ok": cmd_ok, "blocked": cmd_blocked,
        "by_agent": [{"agent": a, "count": n} for a, n in cmd_by_agent.most_common(8)],
    }

    # ── discovery / activity timeline (by day) ────────────────────────────────
    day_find: Counter = Counter()
    for f in findings:
        d = (f.get("data") or {}).get("created_at") or f.get("first_seen") or f.get("last_seen")
        if d:
            day_find[_day(d)] += 1
    day_cmd: Counter = Counter()
    for c in commands:
        if c.get("ts"):
            day_cmd[_day(c["ts"])] += 1
    days = sorted(set(day_find) | set(day_cmd))
    timeline = [{"day": d, "findings": day_find.get(d, 0), "commands": day_cmd.get(d, 0)} for d in days]

    assets = len(by_asset)
    return {
        "engagement_id": engagement_id,
        "kpis": {
            "findings": len(findings), "critical_high": crit_high, "kev": cve["kev"],
            "assets": assets, "commands": cmd_total, "operators": len(operators),
            # tactics counts ONLY the 14 real ATT&CK tactics — a synthetic "Other"
            # bucket (unmapped technique id) must not push the "of 14" over 14.
            "techniques": len(tech_ids),
            "tactics": sum(1 for t in tac_tech if t in _TACTIC_ORDER),
            "promoted": sum(1 for f in findings if f.get("promoted")),
            "exploitable": ex_yes,
        },
        "severity": severity,
        "attack": attack,
        "top_assets": top_assets,
        "coverage": coverage,
        "by_tool": by_tool,
        "cve": cve,
        "exploitability": exploitability,
        "operators": operators,
        "commands": commands_m,
        "timeline": timeline,
        "audit_ok": audit_ok,
        # 3-state off-box-mirror verdict (VERIFIED/TAMPERED/LOCAL_ONLY), or None when no
        # mirror is configured. Pure passthrough — the app computes it, this only echoes.
        "audit_state": audit_state,
        # Live per-operator presence (online/idle/stale + last_seen), or None when the caller
        # passes none. Pure passthrough (the app annotates via core.presence), mirroring audit_state
        # so the dashboard renders real dots instead of inferring joins from the contributor count.
        "presence": presence,
    }
