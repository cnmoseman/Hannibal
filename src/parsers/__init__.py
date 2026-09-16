"""File-parser package: turn uploaded recon files into a ranked target list.

Currently supports BloodHound (SharpHound) collections and AzureHound output.
Add a new file type by writing a detector + parser and registering it in
`analyze_uploads`. The result shape is stable so the frontend stays generic.
"""
from __future__ import annotations

import io
import re
import zipfile
from xml.etree import ElementTree as ET

from src.parsers.common import Target, load_json, rank

# Uploaded archives and XML are attacker-influenceable. Cap per-member decompression so
# a zip bomb can't OOM the backend (audit M9), and refuse XML internal-entity
# declarations so a billion-laughs / XXE document can't (audit M15). Nmap's benign
# `<!DOCTYPE nmaprun>` has no <!ENTITY, so it is unaffected.
_ZIP_MEMBER_MAX = 256 * 1024 * 1024  # 256 MB decompressed per zip member
_XML_ENTITY_DECL_RE = re.compile(rb"<!\s*ENTITY", re.IGNORECASE)
from src.parsers import (azurehound, bloodhound, burp, certipy, cloud, crtsh, discover, gitleaks,
                          graph, httpx as httpx_p, masscan, nessus, nmap, nuclei, pingcastle,
                          roadrecon, roadrecon_posture, zap)
from src.parsers.graph import Graph

# Map a detection tag → MITRE ATT&CK technique, so each observation carries the
# technique a defender/reporter would file it under. Any "ADCS-*" tag → T1649.
_ATTACK_BY_TAG: dict[str, tuple[str, str]] = {
    "kerberoastable": ("T1558.003", "Kerberoasting"),
    "asrep-roastable": ("T1558.004", "AS-REP Roasting"),
    "unconstrained-delegation": ("T1558", "Steal or Forge Kerberos Tickets"),
    "constrained-delegation": ("T1558", "Steal or Forge Kerberos Tickets"),
    "cleartext-cred": ("T1552.001", "Unsecured Credentials: Credentials In Files"),
    "reversible-encryption": ("T1555", "Credentials from Password Stores"),
    "sid-history": ("T1134.005", "SID-History Injection"),
    "privileged-role": ("T1098.003", "Additional Cloud Roles"),
    "graph-app-permission": ("T1098.003", "Additional Cloud Roles"),
    "sp-owner": ("T1098.001", "Additional Cloud Credentials"),
    "app-owner": ("T1098.001", "Additional Cloud Credentials"),
    "group-owner": ("T1098", "Account Manipulation"),
    "federated-cred": ("T1098.001", "Additional Cloud Credentials"),
    "managed-identity": ("T1078.004", "Valid Accounts: Cloud Accounts"),
    "sync-account": ("T1078.004", "Valid Accounts: Cloud Accounts"),
    "guest-privileged": ("T1078.004", "Valid Accounts: Cloud Accounts"),
    "machineaccountquota": ("T1136", "Create Account"),
    "webdav": ("T1557", "Adversary-in-the-Middle"),
    "eol-os": ("T1210", "Exploitation of Remote Services"),
    "no-laps": ("T1550.002", "Pass the Hash"),
    "stale-password": ("T1110", "Brute Force"),
    "pwd-5y+": ("T1110", "Brute Force"),
    "password-not-required": ("T1078", "Valid Accounts"),
    "app-creds": ("T1528", "Steal Application Access Token"),
    "high-value-group": ("T1078", "Valid Accounts"),
    "breach-plaintext": ("T1110.004", "Credential Stuffing"),
    "breach-exposed": ("T1110.004", "Credential Stuffing"),
    # Tier-1 external-file parsers (Nmap / Nessus / Nuclei / Certipy)
    "eternalblue": ("T1210", "Exploitation of Remote Services"),
    "smb-signing-off": ("T1557.001", "LLMNR/NBT-NS Poisoning and SMB Relay"),
    "known-cve-critical": ("T1210", "Exploitation of Remote Services"),
    "known-exploit": ("T1203", "Exploitation for Client Execution"),
    "web-cve": ("T1190", "Exploit Public-Facing Application"),
    "web-rce": ("T1190", "Exploit Public-Facing Application"),
    "web-sqli": ("T1190", "Exploit Public-Facing Application"),
    "web-xss": ("T1189", "Drive-by Compromise"),
    "web-ssrf": ("T1190", "Exploit Public-Facing Application"),
    "web-xxe": ("T1190", "Exploit Public-Facing Application"),
    "web-lfi": ("T1190", "Exploit Public-Facing Application"),
    "web-auth-bypass": ("T1190", "Exploit Public-Facing Application"),
    "web-exposed": ("T1592", "Gather Victim Host Information"),
    "web-misconfig": ("T1592", "Gather Victim Host Information"),
    "web-takeover": ("T1584.001", "Compromise Infrastructure: Domains"),
    "known-cve": ("T1190", "Exploit Public-Facing Application"),
    "wide-surface": ("T1046", "Network Service Discovery"),
    # Tier-2 (PingCastle / httpx-subfinder / Masscan / Burp)
    "ad-privileged": ("T1078.002", "Valid Accounts: Domain Accounts"),
    "ad-anomaly": ("T1078", "Valid Accounts"),
    "ad-trust": ("T1482", "Domain Trust Discovery"),
    "ad-stale": ("T1078", "Valid Accounts"),
    "web-legacy": ("T1190", "Exploit Public-Facing Application"),
    "web-dev-staging": ("T1592", "Gather Victim Host Information"),
    # Tier-3 (ZAP shares web-*; Cloud + creds)
    "cloud-danger": ("T1530", "Data from Cloud Storage"),
    "cred-cracked": ("T1110.002", "Password Cracking"),
    "password-empty": ("T1078", "Valid Accounts"),
    "password-reuse": ("T1110.004", "Credential Stuffing"),
}


def _attack_for(t: dict) -> list[str]:
    """Derive ATT&CK technique labels for a finalized target from its tags."""
    found: dict[str, str] = {}
    for tag in t.get("tags", []):
        if tag.startswith("ADCS-"):
            found["T1649"] = "Steal or Forge Authentication Certificates"
        elif tag in _ATTACK_BY_TAG:
            tid, name = _ATTACK_BY_TAG[tag]
            found[tid] = name
    return [f"{tid} — {name}" for tid, name in found.items()]


def classify_upload(name: str, raw: bytes) -> str:
    """Content-sniff one uploaded file into a routing bucket for the unified drop box.

    Returns one of: "parser" (BloodHound / AzureHound / RoadRecon → analyze_uploads),
    "pentest_tools" (Pentest-Tools.com JSON/CSV export), "gowitness" (a capture .zip with
    screenshots → initial-access ranking), "osint_people" (Discover emails.txt → OSINT
    findings store), or "unknown". Detection is by content, never by filename alone — the
    overloaded .json / .zip extensions are disambiguated by shape.
    """
    lower = name.lower()
    if lower.endswith(".db") or raw[:16] == roadrecon.SQLITE_MAGIC:
        return "parser"                                   # RoadRecon (or other SQLite)
    if lower.endswith(".csv"):
        return "pentest_tools"                            # only pt-import consumes CSV
    if lower.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = zf.namelist()
        except zipfile.BadZipFile:
            return "unknown"
        if any(n.lower().endswith((".png", ".jpg", ".jpeg")) for n in names):
            return "gowitness"                            # screenshots → gowitness capture
        if any(n.lower().endswith((".json", ".db")) for n in names):
            return "parser"                               # BloodHound export zip
        return "unknown"
    if lower.endswith((".xml", ".nessus")) or raw.lstrip()[:5] == b"<?xml":
        return "parser"                                   # Nmap / Nessus / PingCastle / Burp
    if lower.endswith(".jsonl"):
        return "parser"                                   # Nuclei / httpx JSONL
    if lower.endswith((".txt", ".list")) and httpx_p.is_hostlist(raw):
        return "parser"                                   # subfinder host / IP list
    if lower.endswith((".txt", ".list")) and discover.is_email_list(raw):
        return "osint_people"                             # Discover emails.txt → OSINT store
    if lower.endswith(".secrets") or cloud.is_secretsdump(raw):
        return "parser"                                   # impacket secretsdump
    # JSONL detectors before load_json — same reason as in _ingest: NDJSON fallback
    # would turn the payload into a list of dicts that no JSON detector claims.
    if nuclei.is_nuclei(raw) or httpx_p.is_httpx(raw):
        return "parser"
    # gitleaks -f json is a top-level JSON array (not JSONL); its own detector
    # re-parses raw, so route it here before the dict-only JSON dispatch below —
    # a list never matches BloodHound/Certipy/Masscan/… and would fall to "unknown".
    if gitleaks.is_gitleaks(raw):
        return "parser"                                   # gitleaks exposed-secrets report
    # ScoutSuite's JS-wrapped `.js` needs the wrapper peeled before load_json.
    peeled = cloud.strip_js_wrapper(raw) if lower.endswith(".js") else raw
    parsed = load_json(peeled)
    if parsed is None:
        return "unknown"
    if (bloodhound.is_bloodhound(parsed) or azurehound.is_azurehound(parsed)
            or certipy.is_certipy(parsed) or masscan.is_masscan(parsed)
            or zap.is_zap_json(parsed) or cloud.is_scoutsuite(parsed)
            or cloud.is_prowler_ocsf(parsed) or cloud.is_cloudfox(parsed)
            or crtsh.is_crtsh(parsed)):
        return "parser"
    from src.integrations.pentesttools import _is_native_export
    if _is_native_export(parsed):
        return "pentest_tools"
    return "unknown"


def _ingest(name: str, raw: bytes, targets: list[Target], stats: dict,
            sources: set[str], warnings: list[str], g: Graph,
            posture: dict | None = None) -> None:
    """Detect and parse a single (already-unzipped) file's bytes."""
    # RoadRecon ships a SQLite .db (binary) — route it before the JSON path.
    if name.lower().endswith(".db") or raw[:16] == roadrecon.SQLITE_MAGIC:
        kind = roadrecon.classify(raw)
        if kind == "roadrecon":
            roadrecon.parse_roadrecon(raw, targets, stats)
            sources.add("RoadRecon")
            if posture is not None:
                p = roadrecon_posture.extract_posture(raw)
                if p:
                    posture.update(p)
        elif kind == "unreadable":
            mb = len(raw) / (1024 * 1024)
            warnings.append(
                f"{name}: SQLite file appears truncated or corrupt ({mb:.0f} MB received) — the "
                f"upload was likely cut off. Re-upload the full file (large DBs can hit a size limit).")
        elif kind == "other-sqlite":
            warnings.append(f"{name}: a SQLite database, but not a recognized RoadRecon schema.")
        else:
            warnings.append(f"{name}: not a recognized database file.")
        return

    # XML path: Nmap / Nessus / PingCastle / Burp — dispatched by root, never filename.
    lower = name.lower()
    if lower.endswith((".xml", ".nessus")) or raw.lstrip()[:5] == b"<?xml":
        # Refuse XML that declares internal entities: stdlib ElementTree expands them,
        # so a billion-laughs / XXE document could exhaust memory/CPU (audit M15).
        if _XML_ENTITY_DECL_RE.search(raw):
            warnings.append(f"{name}: XML entity declarations are not allowed "
                            f"(possible entity-expansion / XXE) — skipped")
            return
        try:
            # Burp preserves NULL bytes in HTTP fields — strip before parsing.
            root = ET.fromstring(burp.strip_nulls(raw))
        except ET.ParseError as e:
            warnings.append(f"{name}: invalid XML — {e}")
            return
        if nmap.is_nmap(root):
            nmap.parse_nmap(root, targets, stats)
            sources.add("Nmap")
            return
        if nessus.is_nessus(root):
            nessus.parse_nessus(root, targets, stats)
            sources.add("Nessus")
            return
        if pingcastle.is_pingcastle(root):
            pingcastle.parse_pingcastle(root, targets, stats)
            sources.add("PingCastle")
            return
        if burp.is_burp(root):
            burp.parse_burp(root, targets, stats)
            sources.add("Burp")
            return
        if zap.is_zap_xml(root):
            zap.parse_zap_xml(root, targets, stats)
            sources.add("ZAP")
            return
        warnings.append(f"{name}: XML root <{root.tag}> not recognized "
                        f"(Nmap/Nessus/PingCastle/Burp/ZAP expected)")
        return

    # Plain-text host list (subfinder) — one FQDN per line, no JSON braces.
    if lower.endswith((".txt", ".list")) and httpx_p.is_hostlist(raw):
        httpx_p.parse_hostlist(raw, targets, stats)
        sources.add("subfinder")
        return

    # impacket secretsdump — plain-text hash dump; check by content shape.
    if lower.endswith(".secrets") or cloud.is_secretsdump(raw):
        cloud.parse_secretsdump(raw, targets, stats)
        sources.add("secretsdump")
        return

    # JSONL detectors BEFORE load_json — the NDJSON fallback in load_json will
    # happily parse Nuclei/httpx as a list of dicts, so the JSON dispatch below
    # would misclassify them as "unrecognized" instead of routing to their parser.
    if nuclei.is_nuclei(raw):
        nuclei.parse_nuclei(raw, targets, stats)
        sources.add("Nuclei")
        return
    if httpx_p.is_httpx(raw):
        httpx_p.parse_httpx(raw, targets, stats)
        sources.add("httpx")
        return

    # gitleaks -f json: a top-level JSON array of leaks. Detected before the
    # dict-only load_json dispatch below (a list matches no dict detector). The
    # parser redacts every Secret/Match before it lands in a Target reason.
    if gitleaks.is_gitleaks(raw):
        gitleaks.parse_gitleaks(raw, targets, stats)
        sources.add("gitleaks")
        return

    # ScoutSuite ships a `.js` file wrapping a JSON assignment — peel first.
    peeled = cloud.strip_js_wrapper(raw) if lower.endswith(".js") else raw
    parsed = load_json(peeled)
    if parsed is None:
        warnings.append(f"{name}: not valid JSON — skipped")
        return
    if bloodhound.is_bloodhound(parsed):
        bloodhound.parse_bloodhound(parsed, targets, stats)
        graph.ingest_bloodhound(parsed, g)   # collect control/membership edges
        sources.add("BloodHound")
    elif azurehound.is_azurehound(parsed):
        azurehound.parse_azurehound(parsed, targets, stats)
        sources.add("AzureHound")
    elif certipy.is_certipy(parsed):
        certipy.parse_certipy(parsed, targets, stats)
        sources.add("Certipy")
    elif masscan.is_masscan(parsed):
        masscan.parse_masscan(parsed, targets, stats)
        sources.add("Masscan")
    elif zap.is_zap_json(parsed):
        zap.parse_zap_json(parsed, targets, stats)
        sources.add("ZAP")
    elif cloud.is_scoutsuite(parsed):
        cloud.parse_scoutsuite(parsed, targets, stats)
        sources.add("ScoutSuite")
    elif cloud.is_prowler_ocsf(parsed):
        cloud.parse_prowler(parsed, targets, stats)
        sources.add("Prowler")
    elif cloud.is_cloudfox(parsed):
        cloud.parse_cloudfox(parsed, targets, stats)
        sources.add("CloudFox")
    elif crtsh.is_crtsh(parsed):
        crtsh.parse_crtsh(parsed, targets, stats)
        sources.add("crt.sh")
    else:
        warnings.append(f"{name}: unrecognized format "
                        f"(BloodHound/AzureHound/Certipy/Masscan/ZAP/ScoutSuite/"
                        f"Prowler/CloudFox/crt.sh JSON expected)")


def _merge(targets: list[Target]) -> list[Target]:
    """Collapse duplicate principals into one, unioning reasons.

    Keyed by node_id (the stable AD SID / Entra object GUID) when present, since
    the same principal can surface under different display strings — e.g. a
    role-holder named by UPN (`alice@corp.com`) vs. an app/SP owner named by bare
    displayName (`alice`). Falls back to (name, type) only when there's no id.
    """
    by_key: dict[tuple, Target] = {}
    for t in targets:
        key = ("id", t.node_id) if t.node_id else ("nt", t.name.lower(), t.type)
        if key not in by_key:
            by_key[key] = t
            continue
        base = by_key[key]
        seen = {r["text"] for r in base.reasons}
        for r in t.reasons:
            if r["text"] not in seen:
                base.reasons.append(r)
                base.score += r["weight"]
        for tag in t.tags:
            base.tag(tag)
        # Union structured ports too (same host seen by two scanners → one merged port list).
        for p in t.ports:
            base.add_port(p["port"], p["proto"], p["service"], p["product"], p["version"])
        if not base.node_id and t.node_id:
            base.node_id = t.node_id
        # Prefer a fully-qualified UPN over a bare displayName for the merged row.
        if "@" in t.name and "@" not in base.name:
            base.name = t.name
        base.enabled = base.enabled and t.enabled
    return list(by_key.values())


def _deemphasize_redundant_ownership(t: Target) -> None:
    """If a principal already holds a direct CRITICAL directory role, its app/SP/
    group ownership ("hidden-admin") paths grant no new capability — you're already
    at the top. Collapse the verbose per-asset "Owns …" reasons into one muted
    summary and refund their inflated score, so the row's criticality reflects the
    role it actually holds rather than redundant escalation paths."""
    holds_direct_critical_role = any(
        r["severity"] == "critical" and r["text"].startswith("Holds Entra role")
        for r in t.reasons)
    if not holds_direct_critical_role:
        return
    owns = [r for r in t.reasons if r["text"].startswith("Owns ")]
    if not owns:
        return
    t.reasons = [r for r in t.reasons if not r["text"].startswith("Owns ")]
    t.score -= sum(r["weight"] for r in owns)
    t.add(f"Also owns {len(owns)} high-privilege app(s)/service principal(s), but this account "
          f"already holds a direct critical role — ownership adds no new capability (noted for "
          f"persistence/cleanup, not escalation).", 2, "low")


def analyze_uploads(files: list[tuple[str, bytes]]) -> dict:
    """Parse a batch of uploaded files into a ranked analysis result.

    `files` is [(filename, bytes)]. ZIPs are expanded and their JSON members
    parsed individually (BloodHound exports ship as a zip of collection files).
    """
    targets: list[Target] = []
    stats: dict[str, int] = {}
    sources: set[str] = set()
    warnings: list[str] = []
    posture: dict = {}
    g = Graph()

    for name, raw in files:
        if name.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    members = [m for m in zf.namelist() if m.lower().endswith((".json", ".db"))]
                    if not members:
                        warnings.append(f"{name}: zip has no .json/.db members")
                    for m in members:
                        # Bounded streaming read: never inflate more than the cap into
                        # memory, so a decompression bomb can't OOM the backend (M9).
                        # zf.open(...).read(N+1) stops decompressing at the cap regardless
                        # of the member's declared (possibly lied-about) size.
                        with zf.open(m) as fh:
                            data = fh.read(_ZIP_MEMBER_MAX + 1)
                        if len(data) > _ZIP_MEMBER_MAX:
                            warnings.append(
                                f"{name}: member '{m}' exceeds "
                                f"{_ZIP_MEMBER_MAX // (1024 * 1024)} MB decompressed — skipped")
                            continue
                        _ingest(m, data, targets, stats, sources, warnings, g, posture)
            except zipfile.BadZipFile:
                warnings.append(f"{name}: corrupt zip — skipped")
        else:
            _ingest(name, raw, targets, stats, sources, warnings, g, posture)

    # Graph pass: enrich/raise targets that sit on a short path to a Tier-0 node.
    # Must run before _merge (matches by SID; merge collapses by name).
    path_count = graph.annotate_paths(g, targets)
    if path_count:
        stats["attack_paths"] = path_count

    merged = _merge(targets)
    # Post-merge (so direct-role + ownership rows are already one): downplay
    # ownership paths that are redundant against a directly-held critical role.
    for t in merged:
        _deemphasize_redundant_ownership(t)
    ranked = rank(merged)
    severity_counts: dict[str, int] = {}
    for t in ranked:
        t["attack"] = _attack_for(t)
        severity_counts[t["severity"]] = severity_counts.get(t["severity"], 0) + 1

    result: dict = {
        "sources": sorted(sources),
        "stats": stats,
        "severity_counts": severity_counts,
        "target_count": len(ranked),
        "targets": ranked,
        "warnings": warnings,
    }
    if posture:
        result["posture"] = posture
    return result
