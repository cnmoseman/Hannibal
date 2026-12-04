#!/usr/bin/env python3
"""Seed two DEMO engagements — Cannae (Barca Logistics) and Zama (Metellus Financial) — with
rich but entirely FICTIONAL data, so Hannibal can be shown off without any real target data.

Safety: every domain uses the reserved `.example` TLD (RFC 6761 — never resolves) and every IP
is from a reserved documentation/private range (192.0.2/24, 198.51.100/24, 203.0.113/24, 10/8),
so nothing here can ever point at a real host or org. Real CVE identifiers are used only as
vulnerability labels (public knowledge), not as data about the fictional companies.

Idempotent: deletes any prior demo rows (by the fixed ids below) before re-inserting. Run with:
    uv run python scripts/seed_demo_engagements.py
"""
from __future__ import annotations

import json
import re
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.config import get_config
from src.database import get_conn, init_db
from src import findings_store
from src.osint.active_funnel.model import Funnel, Node, NodeType, Stage
from src.osint.active_funnel.scoring import score_node
from src.osint.active_funnel.store import save_funnel

# Engagement id == display name, so the id an operator enrols/pushes under is the
# obvious human label (e.g. "Cannae"), killing the id-vs-display-name mismatch that
# otherwise fails silently at push time with a 403 "<op> not enrolled in <id>".
CANNAE = "Cannae"
ZAMA = "Zama"
TREBIA = "Trebia"
TRASIMENE = "Trasimene"
DEMO_IDS = (CANNAE, ZAMA, TREBIA, TRASIMENE)

# Prior demo ids (before id==name). Wiped alongside the current ids on re-seed so a DB
# seeded under the old scheme does not keep orphaned demo-* engagements next to the new ones.
_LEGACY_DEMO_IDS = ("demo-cannae-barca", "demo-zama-metellus",
                    "demo-trebia-gisco", "demo-trasimene-hanno")

_T0 = datetime(2026, 7, 14, 14, 30, tzinfo=timezone.utc)


def _ts(mins: int = 0) -> str:
    return (_T0 + timedelta(minutes=mins)).isoformat()


# ── real CVE ids used purely as vuln labels: (cvss, severity, category, kev) ──────────────────
_CVES = {
    "CVE-2021-44228": (10.0, "critical", "rce", True),            # Log4Shell
    "CVE-2019-0708":  (9.8,  "critical", "rce", True),            # BlueKeep
    "CVE-2017-5638":  (10.0, "critical", "rce", True),            # Struts2
    "CVE-2021-26855": (9.8,  "critical", "ssrf", True),           # ProxyLogon
    "CVE-2018-13379": (9.8,  "critical", "path-traversal", True), # Fortinet SSL-VPN
    "CVE-2022-1388":  (9.8,  "critical", "auth-bypass", True),    # F5 BIG-IP
    "CVE-2019-11510": (10.0, "critical", "info-disclosure", True),# Pulse Secure
    "CVE-2020-1472":  (10.0, "critical", "priv-esc", True),       # Zerologon
    "CVE-2014-0160":  (7.5,  "high", "info-disclosure", False),   # Heartbleed
    "CVE-2016-2107":  (5.9,  "medium", "crypto", False),          # OpenSSL padding
    "CVE-2015-4000":  (3.7,  "low", "crypto", False),             # Logjam
    # ── extra labels for the vuln-assessment estate (Trasimene) ──
    "CVE-2017-0144":  (8.1,  "high", "rce", True),                # EternalBlue (SMBv1)
    "CVE-2020-0796":  (10.0, "critical", "rce", True),            # SMBGhost
    "CVE-2021-34527": (8.8,  "high", "rce", True),                # PrintNightmare
    "CVE-2021-34473": (9.8,  "critical", "rce", True),            # ProxyShell
    "CVE-2021-41773": (7.5,  "high", "path-traversal", True),     # Apache 2.4.49
    "CVE-2019-19781": (9.8,  "critical", "rce", True),            # Citrix ADC
    "CVE-2022-26134": (9.8,  "critical", "rce", True),            # Confluence OGNL
    "CVE-2022-22965": (9.8,  "critical", "rce", True),            # Spring4Shell
    "CVE-2023-27350": (9.8,  "critical", "auth-bypass", True),    # PaperCut
    "CVE-2020-3452":  (7.5,  "high", "path-traversal", False),    # Cisco ASA file read
    "CVE-2018-15473": (5.3,  "medium", "info-disclosure", False), # OpenSSH user enum
    "CVE-2015-0204":  (3.7,  "low", "crypto", False),             # FREAK
}


def _cmeta(*ids: str) -> dict:
    return {i: {"cvss": _CVES[i][0], "severity": _CVES[i][1],
                "category": _CVES[i][2], "kev": _CVES[i][3]} for i in ids}


def _shodan(ip: str, org: str, ports: list[int], tags: list[str], *cves: str) -> dict:
    meta = _cmeta(*cves)
    return {"ip": ip, "org": org, "ports": sorted(ports), "vulns": list(meta),
            "tags": tags, "cvss": {i: m["cvss"] for i, m in meta.items()},
            "cve_meta": meta, "sources": ["internetdb", "shodan"]}


def _sec(*missing: str) -> dict:
    grade = "ABCDF"[min(len(missing), 4)]
    return {"missing": list(missing), "present": {}, "weak": [], "cookie_issues": [],
            "cors": None, "grade": grade}


def _fp(product: str, role, source: str = "banner") -> dict:
    return {"product": product, "role": role, "source": source}


def _node(value, ntype, stage, data=None, *, selected=False,
          elim_stage=None, elim_reason="") -> Node:
    """Build one funnel node; compute its EASM score from the data for fingerprinted+ hosts.
    For an eliminated node `stage` may be None — its furthest-passed stage is then the one
    before the stage that dropped it (SEED for a resolve drop)."""
    data = data or {}
    from src.osint.active_funnel.model import STAGE_ORDER
    if stage is None and elim_stage is not None:
        stage = STAGE_ORDER[max(0, STAGE_ORDER.index(elim_stage) - 1)]
    n = Node(value=value, ntype=ntype, stage=stage, selected=selected,
             eliminated_stage=elim_stage, eliminated_reason=elim_reason, data=data)
    if elim_stage is None and Stage(stage) in (
            Stage.FINGERPRINT, Stage.SELECT, Stage.DEEP, Stage.PORTS):
        score, breakdown = score_node(value, data)
        data["score"] = score
        data["score_breakdown"] = breakdown
    return n


def _scan_rec(tool: str, host: str, command: str, output: str) -> dict:
    """One per-host Scan-panel record, matching the shape active_funnel.py writes
    (tool/command/output/exit_code/ran_at) so the Select-box tiles, per-row tool tags and the
    scan-result drill-in endpoint all read alike."""
    return {"tool": tool, "command": command, "output": output, "exit_code": 0, "ran_at": _ts()}


def _demo_status(path: str) -> int:
    """A plausible HTTP status for a demo content-discovery hit, so the seeded fuzz carries the
    real-scan {path,status} shape and the 'screenshot discovered pages' feature has a code mix to
    filter on. Login-ish → 302, versioned API → 301, a couple of guarded paths → 403, else 200
    (exposed files/panels — the interesting ones to screenshot)."""
    p = path.lower()
    if any(k in p for k in ("login", "signin", "sign_in", "/auth", "sso")):
        return 302
    if any(k in p for k in ("/api/v", "/v2/", "/v4/")):
        return 301
    if any(k in p for k in ("server-status", "/private", "/actuator/env")):
        return 403
    return 200


def _demo_hits(paths) -> list[dict]:
    """Bare demo paths → [{path, status}] (the real ffuf/feroxbuster parser shape)."""
    out = []
    for p in paths or []:
        s = str(p).strip()
        if s:
            out.append({"path": s if s.startswith("/") else "/" + s, "status": _demo_status(s)})
    return out


def _synth_scans(nodes: list[Node]) -> None:
    """Demo-only: attach a `scans` record to each SELECTED host per tool that plausibly produced
    its loud-stage findings, so the Select box's SCANS tiles and the per-row tool tags read as if
    the operator had run those per-host scans (nuclei/ffuf/nmap from the host's own data, plus
    nikto/feroxbuster on a few web hosts so all the tiles have something)."""
    for n in nodes:
        if n.eliminated_stage is not None or not n.selected:
            continue
        d, host, scans = n.data, n.value, {}
        nuc = d.get("nuclei") or {}
        if nuc.get("count"):
            body = "\n".join(f"[{f.get('severity', 'info')}] {f.get('name') or f.get('template')}"
                             for f in nuc.get("findings", [])) or f"{nuc['count']} matches"
            scans["nuclei"] = _scan_rec("nuclei", host,
                f"nuclei -u https://{host} -tags cve,exposure,misconfig,default-login "
                "-severity low,medium,high,critical -rate-limit 60", body)
        fuzz_hits = _demo_hits(d.get("fuzz"))
        if fuzz_hits:
            body = "\n".join(f"{h['path']:<34}[Status: {h['status']}, Size: {1200 + 37 * i}]"
                             for i, h in enumerate(fuzz_hits))
            scans["ffuf"] = _scan_rec("ffuf", host,
                f"ffuf -u https://{host}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/"
                "common.txt -mc 200,301,302,401,403", body)
        if d.get("open_ports"):
            body = "\n".join((f"{p.get('port')}/tcp  open  {p.get('service', '')}  "
                              f"{p.get('product', '')} {p.get('version', '')}").rstrip()
                             for p in d["open_ports"])
            scans["nmap"] = _scan_rec("nmap", host, f"nmap -sV -sC -Pn -p- {host}", body)
        if any(x in host for x in ("owa.", "legacy-erp.", "www.", "admin.", "grafana")) and d.get("server"):
            scans.setdefault("nikto", _scan_rec("nikto", host,
                f"nikto -host https://{host} -Tuning 123bde",
                f"+ Server: {d.get('server')}\n"
                "+ /: Uncommon header 'x-powered-by' found.\n"
                "+ OSVDB-3092: /admin/: This might be an admin login page.\n"
                "+ /robots.txt: contains 3 disallowed entries."))
        ferox_hits = _demo_hits(list(d.get("paths") or []) + [h["path"] for h in fuzz_hits])[:8]
        if any(x in host for x in ("gitlab.", "portal.", "app.", "api.")) and ferox_hits:
            body = "\n".join(f"{h['status']}      GET        {h['path']}" for h in ferox_hits)
            scans.setdefault("feroxbuster", _scan_rec("feroxbuster", host,
                f"feroxbuster -u https://{host} -w /usr/share/seclists/Discovery/Web-Content/"
                "raft-medium-directories.txt -x php,bak,old", body))
            d["ferox"] = ferox_hits
        if fuzz_hits:
            d["fuzz"] = fuzz_hits            # store the real-scan {path,status} shape
        if scans:
            d["scans"] = scans


H, IP = NodeType.HOST, NodeType.IP
FP, SEL, DEEP, PORTS = Stage.FINGERPRINT, Stage.SELECT, Stage.DEEP, Stage.PORTS


# ════════════════════════════════════════════════════════════════════════════════════════════
# CANNAE — Barca Logistics: mid-size shipping/logistics, on-prem web estate, mostly unshielded.
# ════════════════════════════════════════════════════════════════════════════════════════════
def build_cannae() -> Funnel:
    d = "barca-logistics.example"
    f = Funnel(CANNAE, stealth_profile="polite")
    f.total_requests, f.total_blocks = 1284, 3
    onprem = {"net_org": "Barca Logistics AS64500", "net_asn": "AS64500", "hosting": "on-prem"}

    def op(ip, org=None):
        return {**onprem, **({"net_org": org} if org else {}), "ip": ip}

    nodes: list[Node] = []

    # High-exposure on-prem apps (selected → carried through the loud stages) ------------------
    nodes.append(_node(f"jenkins.{d}", H, DEEP, selected=True, data={
        **op("192.0.2.31"), "scheme": "https", "http_status": 403, "title": "Dashboard [Jenkins]",
        "port": 443,
        "server": "Jetty(9.4.43.v20210629)", "technologies": ["Jenkins", "Java", "Jetty"],
        "login_panel": True, "fingerprints": [_fp("Jenkins", "dev/ops infrastructure")],
        # Wide-port liveness: this host answers on several web ports (host-node + port-children).
        "ports": [
            {"port": 443, "scheme": "https", "http_status": 403, "title": "Dashboard [Jenkins]",
             "server": "Jetty(9.4.43.v20210629)"},
            {"port": 8080, "scheme": "http", "http_status": 200, "title": "Dashboard [Jenkins]",
             "server": "Jetty(9.4.43.v20210629)"},
            {"port": 8443, "scheme": "https", "http_status": 200, "title": "Nexus Repository Manager",
             "server": "nginx"}],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
        "security": _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("192.0.2.31", "Barca Logistics", [443, 8080, 8443, 50000],
                          ["jenkins", "self-signed"], "CVE-2017-5638"),
        "nuclei": {"count": 3, "findings": [
            {"template": "jenkins-exposed", "severity": "high", "name": "Jenkins dashboard exposed"},
            {"template": "git-config", "severity": "medium", "name": "/.git/config accessible"},
            {"template": "default-login", "severity": "critical", "name": "Weak/default credentials"}]},
        "paths": ["/.git/HEAD", "/script", "/api/json"],
        "fuzz": ["/backup", "/jenkins/script"],
        # Two-phase Ports output (v1.9.0): -sV -O + NSE on the discovered open ports.
        "os": "Linux 3.10 - 4.11 (94%)",
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "Jetty", "version": "9.4.43",
             "scripts": [{"id": "ssl-cert", "output": "Subject: CN=jenkins.barca-logistics.example / self-signed"}]},
            {"port": 8080, "proto": "tcp", "service": "http-proxy", "product": "Jetty", "version": "9.4.43",
             "scripts": [{"id": "http-title", "output": "Dashboard [Jenkins]"}]},
            {"port": 8443, "proto": "tcp", "service": "https-alt", "product": "nginx", "version": "1.18.0",
             "scripts": [{"id": "http-title", "output": "Nexus Repository Manager"}]},
            {"port": 50000, "proto": "tcp", "service": "jenkins-agent", "product": "Jenkins JNLP agent", "version": ""}],
        "host_scripts": [{"id": "smb-os-discovery", "output": "OS: (unavailable) · not a Windows host"}]}))

    nodes.append(_node(f"owa.{d}", H, DEEP, selected=True, data={
        **op("192.0.2.34"), "scheme": "https", "http_status": 200, "title": "Outlook Web App",
        "server": "Microsoft-IIS/10.0", "technologies": ["IIS", "ASP.NET", "Exchange"],
        "login_panel": True, "fingerprints": [_fp("Microsoft Exchange OWA", "authentication")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "Permissions-Policy"),
        "shodan": _shodan("192.0.2.34", "Barca Logistics", [443, 25, 587],
                          ["exchange", "owa"], "CVE-2021-26855"),
        "nuclei": {"count": 1, "findings": [
            {"template": "exchange-proxylogon", "severity": "critical",
             "name": "Exchange ProxyLogon (CVE-2021-26855) likely"}]},
        "paths": ["/owa/auth/logon.aspx", "/ecp/"],
        "os": "Windows Server 2016 (91%)",
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "Microsoft IIS httpd", "version": "10.0",
             "scripts": [{"id": "http-title", "output": "Outlook Web App"},
                         {"id": "ssl-cert", "output": "Issuer: DigiCert · valid"}]},
            {"port": 25, "proto": "tcp", "service": "smtp", "product": "Microsoft Exchange smtpd", "version": "",
             "scripts": [{"id": "smtp-commands", "output": "STARTTLS, AUTH, 8BITMIME"}]},
            {"port": 587, "proto": "tcp", "service": "submission", "product": "Microsoft Exchange", "version": ""}],
        "host_scripts": [{"id": "smb-os-discovery", "output": "OS: Windows Server 2016 · Domain: BARCA"}]}))

    nodes.append(_node(f"vpn.{d}", H, DEEP, selected=True, data={
        **op("192.0.2.40"), "scheme": "https", "http_status": 200, "title": "SSL-VPN Portal",
        "server": "", "technologies": ["Fortinet FortiGate"], "login_panel": True,
        "fingerprints": [_fp("Fortinet FortiGate SSL-VPN", "remote access")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
        "security": _sec("HSTS", "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"),
        "shodan": _shodan("192.0.2.40", "Barca Logistics", [443, 10443],
                          ["fortinet", "ssl-vpn"], "CVE-2018-13379"),
        "nuclei": {"count": 1, "findings": [
            {"template": "fortios-path-traversal", "severity": "critical",
             "name": "FortiOS SSL-VPN path traversal (CVE-2018-13379)"}]},
        "paths": ["/remote/login", "/remote/fgt_lang"],
        "os": "FortiOS 6.0.4 (appliance)",
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "Fortinet SSL-VPN", "version": "",
             "scripts": [{"id": "http-fortinet-cve-2018-13379",
                          "output": "VULNERABLE (detection): /remote/fgt_lang path traversal"}]},
            {"port": 10443, "proto": "tcp", "service": "https-alt", "product": "Fortinet FortiGate", "version": ""}]}))

    nodes.append(_node(f"gitlab.{d}", H, DEEP, selected=True, data={
        **op("192.0.2.32"), "scheme": "https", "http_status": 200, "title": "GitLab",
        "server": "nginx", "technologies": ["GitLab", "Ruby", "nginx"], "login_panel": True,
        "fingerprints": [_fp("GitLab", "dev/ops infrastructure")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy"),
        "shodan": _shodan("192.0.2.32", "Barca Logistics", [443, 22], ["gitlab"]),
        "nuclei": {"count": 3, "findings": [
            {"template": "gitlab-public-repos", "severity": "medium", "name": "Public repositories listed"},
            {"template": "gitlab-user-enum", "severity": "low", "name": "User enumeration possible"},
            {"template": "gitlab-ci-secrets", "severity": "high",
             "name": "CI job logs leak a deploy token + registry password"}]},
        "paths": ["/explore", "/users/sign_in", "/barca/deploy/-/jobs"], "fuzz": ["/api/v4/projects"],
        "os": "Linux 4.15 (95%)",
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "nginx", "version": "1.18.0",
             "scripts": [{"id": "http-title", "output": "GitLab"}]},
            {"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH", "version": "7.6p1",
             "scripts": [{"id": "ssh-hostkey", "output": "2048 SHA256:… (RSA)"}]}]}))

    nodes.append(_node(f"legacy-erp.{d}", H, DEEP, selected=True, data={
        **op("192.0.2.51"), "scheme": "http", "http_status": 200, "title": "Barca ERP — Login",
        "server": "Apache/2.2.15 (CentOS)", "technologies": ["Apache", "PHP/5.3", "MySQL"],
        "login_panel": True, "operator_type": "Login Portal",
        "tls": {"protocol": "TLSv1", "expired": True, "self_signed": True},
        "security": _sec("HSTS", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"),
        "shodan": _shodan("192.0.2.51", "Barca Logistics", [80, 3306],
                          ["php", "eol", "expired-cert"], "CVE-2014-0160", "CVE-2015-4000"),
        "nuclei": {"count": 3, "findings": [
            {"template": "php-info", "severity": "low", "name": "phpinfo() exposed"},
            {"template": "sql-error", "severity": "medium", "name": "SQL error disclosure"},
            {"template": "mysql-native-password", "severity": "high",
             "name": "MySQL 5.5 reachable from the internet (native auth)"}]},
        "paths": ["/phpinfo.php", "/config.bak", "/admin/login.php"],
        "fuzz": ["/backup.sql", "/uploads"],
        "os": "Linux 2.6.32 - 3.10 (CentOS 6, EOL) (97%)",
        "open_ports": [
            {"port": 80, "proto": "tcp", "service": "http", "product": "Apache httpd", "version": "2.2.15",
             "scripts": [{"id": "http-title", "output": "Barca ERP — Login"},
                         {"id": "http-git", "output": "/.git/ found — source disclosure"}]},
            {"port": 3306, "proto": "tcp", "service": "mysql", "product": "MySQL", "version": "5.5.68",
             "scripts": [{"id": "mysql-info", "output": "Protocol 10 · unauthenticated banner grab OK"}]}]}))

    # nmap done (Ports), nuclei still pending — a host mid-way through the loud stages.
    nodes.append(_node(f"remote.{d}", H, PORTS, selected=True, data={
        **op("192.0.2.41"), "scheme": "https", "http_status": 403, "title": "RD Web Access",
        "server": "Microsoft-IIS/8.5", "technologies": ["IIS", "RD Gateway"], "login_panel": True,
        "fingerprints": [_fp("Microsoft RD Web Access", "remote access")],
        "tls": {"protocol": "TLSv1.1", "expired": False, "self_signed": False},
        "security": _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("192.0.2.41", "Barca Logistics", [443, 3389],
                          ["rdp", "rd-gateway"], "CVE-2019-0708"),
        "os": "Windows Server 2012 R2 (89%)",
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "Microsoft IIS httpd", "version": "8.5"},
            {"port": 3389, "proto": "tcp", "service": "ms-wbt-server", "product": "Microsoft Terminal Services",
             "version": "", "scripts": [{"id": "rdp-vuln-ms12-020", "output": "detection: NLA not enforced"},
                                        {"id": "rdp-ntlm-info", "output": "Target: BARCA · DNS: dc01.barca-logistics.example"}]}]}))

    # Active Directory / lateral-movement surface — an internal DC reachable from the tested
    # segment (SMB signing OFF → relay path). nmap done (Ports); shows the AD dimension. --------
    nodes.append(_node(f"dc01.{d}", H, PORTS, selected=True, data={
        **op("192.0.2.5"), "scheme": "", "http_status": 0, "title": "",
        "server": "", "technologies": ["Windows Server 2016", "Active Directory", "SMB", "LDAP"],
        "fingerprints": [_fp("Windows Domain Controller", "infrastructure")],
        "security": _sec(),
        "shodan": _shodan("192.0.2.5", "Barca Logistics", [88, 135, 139, 389, 445, 636, 3268, 3389],
                          ["windows", "domain-controller", "smb-signing-off"], "CVE-2020-1472"),
        "os": "Windows Server 2016 (98%)",
        "open_ports": [
            {"port": 445, "proto": "tcp", "service": "microsoft-ds", "product": "Windows SMB", "version": "",
             "scripts": [{"id": "smb-security-mode", "output": "message_signing: disabled (DANGEROUS)"},
                         {"id": "smb2-security-mode", "output": "Signing enabled but NOT required"},
                         {"id": "smb-enum-shares", "output": "NETLOGON, SYSVOL, and 'barca-share$' readable via null session"}]},
            {"port": 389, "proto": "tcp", "service": "ldap", "product": "Microsoft AD LDAP", "version": "",
             "scripts": [{"id": "ldap-rootdse", "output": "domain: barca.local · DC: dc01"}]},
            {"port": 88, "proto": "tcp", "service": "kerberos-sec", "product": "Microsoft Windows Kerberos", "version": ""}],
        "host_scripts": [{"id": "smb-os-discovery", "output": "OS: Windows Server 2016 · Domain: BARCA · FQDN: dc01.barca.local"}]}))

    # Fingerprinted alive cohort (not hand-picked) --------------------------------------------
    fp_hosts = [
        (f"www.{d}", "192.0.2.10", 200, "Barca Logistics — Global Shipping & Freight",
         "nginx", ["nginx", "PHP", "jQuery", "Bootstrap"], False, "Marketing / Info",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("Content-Security-Policy"), _shodan("192.0.2.10", "Barca Logistics", [80, 443], ["cms"])),
        (f"portal.{d}", "192.0.2.20", 200, "Customer Portal — Sign In",
         "nginx", ["nginx", "React", "Node.js"], True, "Login Portal",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("Content-Security-Policy", "Permissions-Policy"),
         _shodan("192.0.2.20", "Barca Logistics", [443], ["portal"])),
        (f"tracking.{d}", "192.0.2.21", 200, "Shipment Tracking",
         "Apache/2.4.41", ["Apache", "PHP", "jQuery"], False, "API / Service",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy"),
         _shodan("192.0.2.21", "Barca Logistics", [80, 443], [])),
        (f"api.{d}", "192.0.2.22", 401, "",
         "nginx", ["nginx", "Node.js", "Express"], False, "API / Service",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("Content-Security-Policy"),
         _shodan("192.0.2.22", "Barca Logistics", [443, 8443], ["api"])),
        (f"staging.{d}", "192.0.2.60", 200, "Barca ERP [STAGING]",
         "Apache/2.4.41", ["Apache", "PHP", "Laravel"], True, "Dev / Staging",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.60", "Barca Logistics", [80, 443], ["staging", "self-signed"])),
        (f"dev.{d}", "192.0.2.61", 200, "Dev Sandbox",
         "nginx", ["nginx", "Vue.js"], False, "Dev / Staging",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"),
         _shodan("192.0.2.61", "Barca Logistics", [80, 443], ["staging"])),
        (f"mail.{d}", "192.0.2.35", 200, "Webmail",
         "Microsoft-IIS/10.0", ["IIS", "Exchange"], True, None,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("Content-Security-Policy"),
         _shodan("192.0.2.35", "Barca Logistics", [443, 25], ["exchange"])),
        (f"hr.{d}", "192.0.2.24", 200, "Barca HR — Employee Self Service",
         "Apache/2.4.41", ["Apache", "PHP", "jQuery"], True, "Login Portal",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy"),
         _shodan("192.0.2.24", "Barca Logistics", [443], [])),
        (f"fleet.{d}", "192.0.2.25", 200, "Fleet Management Console",
         "nginx", ["nginx", "Angular"], True, "Dashboard (Kibana/Grafana)",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy"),
         _shodan("192.0.2.25", "Barca Logistics", [443], ["dashboard"])),
        (f"warehouse.{d}", "192.0.2.26", 200, "WMS",
         "Apache Tomcat/8.5.50", ["Tomcat", "Java"], True, None,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.26", "Barca Logistics", [8080, 8443], ["tomcat"])),
        (f"shop.{d}", "192.0.2.11", 200, "Barca Store",
         "nginx", ["nginx", "WooCommerce", "WordPress", "PHP"], False, "Marketing / Info",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("Content-Security-Policy"),
         _shodan("192.0.2.11", "Barca Logistics", [80, 443], ["wordpress"])),
        (f"careers.{d}", "192.0.2.12", 200, "Careers at Barca Logistics",
         "nginx", ["nginx", "WordPress"], False, "Marketing / Info",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy"),
         _shodan("192.0.2.12", "Barca Logistics", [80, 443], ["wordpress"])),
        (f"blog.{d}", "192.0.2.13", 200, "Barca Logistics Blog",
         "Apache/2.4.41", ["Apache", "WordPress", "PHP"], False, "Marketing / Info",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.13", "Barca Logistics", [80, 443], ["wordpress"])),
        (f"ftp.{d}", "192.0.2.45", 200, "FileZilla Web",
         "nginx", ["nginx"], False, "File / Storage",
         {"protocol": "TLSv1.1", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.45", "Barca Logistics", [21, 80, 443], ["ftp", "self-signed"])),
        (f"vpn2.{d}", "192.0.2.42", 200, "GlobalProtect Portal",
         "", ["Palo Alto GlobalProtect"], True, "Login Portal",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"),
         _shodan("192.0.2.42", "Barca Logistics", [443], ["vpn", "globalprotect"])),
        (f"grafana.{d}", "192.0.2.27", 200, "Grafana",
         "nginx", ["Grafana", "nginx"], True, "Dashboard (Kibana/Grafana)",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.27", "Barca Logistics", [443, 3000], ["grafana", "self-signed"])),
        (f"vault.{d}", "192.0.2.28", 200, "Vault",
         "", ["HashiCorp Vault"], True, "Admin Panel",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy"),
         _shodan("192.0.2.28", "Barca Logistics", [8200], ["vault", "self-signed"])),
        (f"phpmyadmin.{d}", "192.0.2.52", 200, "phpMyAdmin",
         "Apache/2.4.41", ["Apache", "phpMyAdmin", "PHP"], True, "Admin Panel",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.52", "Barca Logistics", [443], ["phpmyadmin"])),
        (f"support.{d}", "192.0.2.14", 200, "Barca Support Center",
         "nginx", ["nginx", "Zammad"], True, "Login Portal",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy"),
         _shodan("192.0.2.14", "Barca Logistics", [443], [])),
        (f"vpn-test.{d}", "192.0.2.43", 403, "",
         "nginx", ["nginx"], False, "Dev / Staging",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.43", "Barca Logistics", [443], ["staging", "self-signed"])),
        (f"intranet.{d}", "192.0.2.23", 200, "Barca Intranet — SharePoint",
         "Microsoft-IIS/8.5", ["IIS", "SharePoint 2013", "ASP.NET"], True, "Login Portal",
         {"protocol": "TLSv1.1", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.23", "Barca Logistics", [80, 443], ["sharepoint", "eol"])),
        (f"backup.{d}", "192.0.2.46", 200, "Synology DiskStation",
         "nginx", ["Synology DSM", "nginx"], True, "File / Storage",
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.46", "Barca Logistics", [443, 5000, 5001], ["nas", "synology", "self-signed"])),
        (f"pbx.{d}", "192.0.2.47", 200, "FreePBX Administration",
         "Apache/2.4.6", ["Apache", "FreePBX", "Asterisk", "PHP"], True, "Admin Panel",
         {"protocol": "TLSv1.1", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("192.0.2.47", "Barca Logistics", [80, 443, 5060], ["voip", "freepbx", "self-signed"])),
    ]
    # A few public marketing/content sites are fronted by a CDN (content delivery only — no WAF,
    # so the origins stay directly reachable and EASM scores are unchanged). The rest of the
    # on-prem app + infrastructure estate is unshielded.
    cdn_front = {f"www.{d}": "akamai", f"shop.{d}": "fastly",
                 f"careers.{d}": "cloudflare", f"blog.{d}": "cloudflare"}
    for (v, ip, st, title, srv, tech, login, otype, tls, sec, shod) in fp_hosts:
        data = {**op(ip), "scheme": "https" if st != 200 or "443" in str(shod["ports"]) else "https",
                "http_status": st, "title": title, "server": srv, "technologies": tech,
                "tls": tls, "security": sec, "shodan": shod}
        if login:
            data["login_panel"] = True
        if otype:
            data["operator_type"] = otype
        if v in cdn_front:
            data["cdn"] = True
            data["cdn_name"] = cdn_front[v]
        nodes.append(_node(v, H, FP, data))

    # Eliminated: liveness. Cannae runs the `polite` profile → the ACTIVE nmap pre-filter, so the
    # dead-skip reason is nmap's "no open web port" (Zama uses sneaky → the passive InternetDB reason).
    nodes.append(_node(f"printer.{d}", H, None, {**op("192.0.2.90")}, elim_stage=Stage.LIVENESS,
                       elim_reason="no open web port"))
    nodes.append(_node(f"iot-gw.{d}", H, None, {**op("192.0.2.91")}, elim_stage=Stage.LIVENESS,
                       elim_reason="no open web port"))
    nodes.append(_node(f"smtp2.{d}", H, None, {**op("192.0.2.36")}, elim_stage=Stage.LIVENESS,
                       elim_reason="no HTTP/S response"))
    nodes.append(_node(f"ns1.{d}", H, None, {**op("192.0.2.2")}, elim_stage=Stage.LIVENESS,
                       elim_reason="no HTTP/S response"))
    # Eliminated: resolve (dead DNS) ----------------------------------------------------------
    for sub in ("old-intranet", "test-vm7", "decommissioned", "vpn-old", "sharepoint2013"):
        nodes.append(_node(f"{sub}.{d}", H, None, {}, elim_stage=Stage.RESOLVE,
                           elim_reason="no DNS resolution"))
    # Eliminated: select (parked/empty — operator drops parked pages by hand) -----------------
    nodes.append(_node(f"parked.{d}", H, None, {**op("192.0.2.99"), "scheme": "https",
                       "http_status": 200, "title": "Domain parked", "server": "nginx"},
                       elim_stage=Stage.SELECT, elim_reason="parked/empty page"))
    # A couple of raw IP nodes from the seed ---------------------------------------------------
    nodes.append(_node("192.0.2.70", IP, FP, {**op("192.0.2.70"), "scheme": "https",
                       "http_status": 200, "title": "Nagios Core", "server": "Apache/2.4.41",
                       "technologies": ["Apache", "Nagios"], "login_panel": True,
                       "operator_type": "Dashboard (Kibana/Grafana)",
                       "tls": {"protocol": "TLSv1.1", "expired": True, "self_signed": True},
                       "security": _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
                       "shodan": _shodan("192.0.2.70", "Barca Logistics", [80, 443],
                                         ["nagios", "expired-cert"], "CVE-2016-2107")}))

    for n in nodes:
        f.nodes[n.value] = n
    return f


# ════════════════════════════════════════════════════════════════════════════════════════════
# ZAMA — Metellus Financial: fintech, cloud-heavy, mostly WAF-fronted (shielded, high-value).
# ════════════════════════════════════════════════════════════════════════════════════════════
def build_zama() -> Funnel:
    d = "metellus-financial.example"
    f = Funnel(ZAMA, stealth_profile="sneaky")
    f.total_requests, f.total_blocks = 947, 12
    cf = {"net_org": "Cloudflare, Inc.", "net_asn": "AS13335", "hosting": "cloud",
          "cdn": True, "cdn_name": "cloudflare", "waf": "Cloudflare"}
    aws = {"net_org": "Amazon.com, Inc.", "net_asn": "AS16509", "hosting": "cloud"}

    nodes: list[Node] = []

    # WAF-fronted high-value apps (selected) --------------------------------------------------
    nodes.append(_node(f"login.{d}", H, DEEP, selected=True, data={
        **cf, "ip": "198.51.100.10", "scheme": "https", "http_status": 200,
        "title": "Metellus Financial — Secure Sign In", "server": "cloudflare",
        "technologies": ["Cloudflare", "React", "OAuth2"], "login_panel": True,
        "operator_type": "Login Portal", "fingerprints": [_fp("Okta", "authentication", "header")],
        "tls": {"protocol": "TLSv1.3", "expired": False, "self_signed": False},
        "security": _sec(),
        "shodan": _shodan("198.51.100.10", "Cloudflare", [443], ["cloudflare", "waf"]),
        "nuclei": {"count": 1, "findings": [
            {"template": "cors-misconfig", "severity": "medium", "name": "Permissive CORS on auth API"}]},
        "paths": ["/.well-known/openid-configuration"],
        "open_ports": [{"port": 443, "service": "https"}]}))

    nodes.append(_node(f"admin.{d}", H, DEEP, selected=True, data={
        **aws, "ip": "198.51.100.20", "scheme": "https", "http_status": 403,
        "title": "Metellus Admin Console", "server": "nginx", "technologies": ["nginx", "React"],
        "login_panel": True, "operator_type": "Admin Panel",
        "fingerprints": [_fp("Internal Admin Panel", "admin interface")],
        "tls": {"protocol": "TLSv1.3", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy"),
        "shodan": _shodan("198.51.100.20", "Amazon AWS", [443], ["aws"]),
        "nuclei": {"count": 2, "findings": [
            {"template": "admin-panel-exposed", "severity": "high", "name": "Admin console reachable from internet"},
            {"template": "jwt-none-alg", "severity": "high", "name": "JWT accepts alg=none"}]},
        "paths": ["/admin/api/users", "/actuator/health"],
        "fuzz": ["/actuator/env", "/admin/config"],
        "open_ports": [{"port": 443, "service": "https"}]}))

    nodes.append(_node(f"grafana-uat.{d}", H, DEEP, selected=True, data={
        **aws, "ip": "203.0.113.30", "scheme": "https", "http_status": 200,
        "title": "Grafana", "server": "nginx", "technologies": ["Grafana", "nginx"], "port": 443,
        "login_panel": True, "fingerprints": [_fp("Grafana", "dev/ops infrastructure")],
        # Wide-port liveness caught the Grafana app on its native :3000 alongside the nginx :443.
        "ports": [
            {"port": 443, "scheme": "https", "http_status": 200, "title": "Grafana", "server": "nginx"},
            {"port": 3000, "scheme": "http", "http_status": 200, "title": "Grafana", "server": ""}],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
        "security": _sec("Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("203.0.113.30", "Amazon AWS", [443, 3000],
                          ["grafana", "self-signed", "no-waf"]),
        "nuclei": {"count": 2, "findings": [
            {"template": "grafana-unauth", "severity": "high", "name": "Grafana anonymous access enabled"},
            {"template": "grafana-lfi", "severity": "critical", "name": "Grafana path traversal (plugin)"}]},
        "paths": ["/api/datasources", "/public/plugins/"],
        "open_ports": [{"port": 443, "service": "https"}, {"port": 3000, "service": "grafana"}]}))

    nodes.append(_node(f"payments-api.{d}", H, DEEP, selected=True, data={
        **cf, "ip": "198.51.100.11", "scheme": "https", "http_status": 401,
        "title": "", "server": "cloudflare", "technologies": ["Cloudflare", "Kong", "Java"],
        "operator_type": "API / Service", "fingerprints": [_fp("Kong API Gateway", "api surface")],
        "tls": {"protocol": "TLSv1.3", "expired": False, "self_signed": False},
        "security": _sec(),
        "shodan": _shodan("198.51.100.11", "Cloudflare", [443], ["cloudflare", "waf", "api"]),
        "nuclei": {"count": 1, "findings": [
            {"template": "swagger-exposed", "severity": "medium", "name": "Swagger/OpenAPI spec exposed"}]},
        "paths": ["/v2/swagger.json", "/openapi.json"]}))

    # nmap done (Ports), nuclei still pending.
    nodes.append(_node(f"kyc-uat.{d}", H, PORTS, selected=True, data={
        **aws, "ip": "203.0.113.31", "scheme": "https", "http_status": 200,
        "title": "KYC Onboarding [UAT]", "server": "nginx", "technologies": ["nginx", "Django", "Python"],
        "login_panel": True, "operator_type": "Dev / Staging",
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
        "security": _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("203.0.113.31", "Amazon AWS", [443], ["staging", "no-waf", "self-signed"]),
        "open_ports": [{"port": 443, "service": "https"}]}))

    # Fingerprinted alive cohort --------------------------------------------------------------
    fp_hosts = [
        (f"www.{d}", "198.51.100.5", 200, "Metellus Financial — Modern Banking",
         "cloudflare", ["Cloudflare", "Next.js", "React"], False, "Marketing / Info", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.5", "Cloudflare", [443], ["cloudflare", "waf"])),
        (f"app.{d}", "198.51.100.6", 200, "Metellus — Online Banking",
         "cloudflare", ["Cloudflare", "React", "GraphQL"], True, "Login Portal", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.6", "Cloudflare", [443], ["cloudflare", "waf"])),
        (f"api.{d}", "198.51.100.7", 401, "",
         "cloudflare", ["Cloudflare", "Kong"], False, "API / Service", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.7", "Cloudflare", [443], ["cloudflare", "waf", "api"])),
        (f"dashboard.{d}", "198.51.100.8", 200, "Customer Dashboard",
         "cloudflare", ["Cloudflare", "Vue.js"], True, "Dashboard (Kibana/Grafana)", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.8", "Cloudflare", [443], ["cloudflare", "waf"])),
        (f"sso.{d}", "198.51.100.12", 200, "Single Sign-On",
         "cloudflare", ["Cloudflare", "Okta"], True, "Login Portal", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.12", "Cloudflare", [443], ["cloudflare", "waf", "sso"])),
        (f"docs.{d}", "198.51.100.13", 200, "Developer Documentation",
         "cloudflare", ["Cloudflare", "Docusaurus"], False, "Marketing / Info", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.13", "Cloudflare", [443], ["cloudflare"])),
        (f"status.{d}", "198.51.100.14", 200, "Metellus Status",
         "cloudflare", ["Cloudflare", "Statuspage"], False, "Marketing / Info", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.14", "Cloudflare", [443], ["cloudflare"])),
        (f"mobile-api.{d}", "198.51.100.15", 403, "",
         "cloudflare", ["Cloudflare", "Node.js"], False, "API / Service", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.15", "Cloudflare", [443], ["cloudflare", "waf", "api"])),
        (f"assets.{d}", "203.0.113.10", 200, "",
         "AmazonS3", ["Amazon S3", "CloudFront"], False, "File / Storage", aws,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec("Content-Security-Policy"),
         _shodan("203.0.113.10", "Amazon AWS", [443], ["s3", "cloudfront"])),
        (f"cdn.{d}", "203.0.113.11", 200, "",
         "CloudFront", ["CloudFront"], False, None, aws,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("203.0.113.11", "Amazon AWS", [443], ["cloudfront"])),
        (f"kibana-dev.{d}", "203.0.113.32", 200, "Kibana",
         "nginx", ["Kibana", "Elasticsearch", "nginx"], False, "Dashboard (Kibana/Grafana)", aws,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy", "X-Frame-Options"),
         _shodan("203.0.113.32", "Amazon AWS", [443, 5601], ["kibana", "no-waf", "self-signed"])),
        (f"dev.{d}", "203.0.113.33", 200, "Metellus [DEV]",
         "nginx", ["nginx", "React"], True, "Dev / Staging", aws,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
         _shodan("203.0.113.33", "Amazon AWS", [443], ["staging", "no-waf"])),
        (f"uat.{d}", "203.0.113.34", 200, "Metellus [UAT]",
         "nginx", ["nginx", "React"], True, "Dev / Staging", aws,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"),
         _shodan("203.0.113.34", "Amazon AWS", [443], ["staging", "no-waf"])),
    ]
    for (v, ip, st, title, srv, tech, login, otype, base, tls, sec, shod) in fp_hosts:
        data = {**base, "ip": ip, "scheme": "https", "http_status": st, "title": title,
                "server": srv, "technologies": tech, "tls": tls, "security": sec, "shodan": shod}
        if login:
            data["login_panel"] = True
        if otype:
            data["operator_type"] = otype
        nodes.append(_node(v, H, FP, data))

    # Open S3 bucket — an exposed cloud storage host (high signal for a fintech) ---------------
    nodes.append(_node(f"s3-backups.{d}", H, FP, {
        **aws, "ip": "203.0.113.12", "scheme": "https", "http_status": 200,
        "title": "Index of /backups", "server": "AmazonS3",
        "technologies": ["Amazon S3"], "operator_type": "File / Storage",
        "fingerprints": [_fp("Open S3 Bucket", "cloud storage", "banner")],
        "tls": {"protocol": "TLSv1.3", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("203.0.113.12", "Amazon AWS", [443], ["s3", "public-bucket", "no-waf"])}))

    # Subdomain takeover — a dangling CNAME to a deprovisioned SaaS bucket (claimable) ----------
    nodes.append(_node(f"blog.{d}", H, FP, {
        **aws, "ip": "", "scheme": "https", "http_status": 404,
        "title": "404 — NoSuchBucket", "server": "AmazonS3",
        "technologies": ["Amazon S3 (unclaimed)"], "operator_type": "File / Storage",
        "fingerprints": [_fp("Subdomain Takeover (dangling CNAME)", "takeover", "banner")],
        "tls": {"protocol": "TLSv1.3", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "X-Frame-Options"),
        "cname": "metellus-blog-legacy.s3.amazonaws.com",
        "shodan": _shodan("", "Amazon AWS", [443], ["s3", "takeover", "dangling-cname"])}))

    # CI/CD host on a bare AWS origin — build logs leak secrets (selected, deep) ---------------
    nodes.append(_node(f"ci.{d}", H, DEEP, selected=True, data={
        **aws, "ip": "203.0.113.35", "scheme": "https", "http_status": 200,
        "title": "Metellus CI — Pipelines", "server": "nginx",
        "technologies": ["GitLab CI", "nginx", "Docker"], "login_panel": True,
        "operator_type": "Dev / Staging", "fingerprints": [_fp("GitLab CI Runner", "dev/ops infrastructure")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
        "security": _sec("Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("203.0.113.35", "Amazon AWS", [443], ["ci", "gitlab", "no-waf", "self-signed"]),
        "nuclei": {"count": 2, "findings": [
            {"template": "ci-secrets-in-logs", "severity": "high",
             "name": "Build logs expose an AWS access key + registry password"},
            {"template": "exposed-docker-registry", "severity": "medium",
             "name": "Docker registry API readable without auth"}]},
        "paths": ["/-/jobs", "/api/v4/projects", "/v2/_catalog"], "fuzz": ["/-/artifacts"],
        "open_ports": [{"port": 443, "service": "https"}, {"port": 5000, "service": "docker-registry"}]}))

    # Eliminated: liveness (one via the NEW passive InternetDB pre-filter) ---------------------
    nodes.append(_node(f"vpn-legacy.{d}", H, None, {**aws, "ip": "203.0.113.90"},
                       elim_stage=Stage.LIVENESS, elim_reason="no web port in Shodan data"))
    nodes.append(_node(f"smtp.{d}", H, None, {**aws, "ip": "203.0.113.91"},
                       elim_stage=Stage.LIVENESS, elim_reason="no HTTP/S response"))
    # Eliminated: resolve (dead DNS) ----------------------------------------------------------
    for sub in ("old-app", "test-sandbox", "jenkins-old", "beta2024", "internal-wiki"):
        nodes.append(_node(f"{sub}.{d}", H, None, {}, elim_stage=Stage.RESOLVE,
                           elim_reason="no DNS resolution"))
    # Eliminated: select (parked — operator drops parked pages by hand) -----------------------
    nodes.append(_node(f"promo.{d}", H, None, {**cf, "ip": "198.51.100.99", "scheme": "https",
                       "http_status": 200, "title": "Coming soon", "server": "cloudflare"},
                       elim_stage=Stage.SELECT, elim_reason="parked/empty page"))

    for n in nodes:
        f.nodes[n.value] = n
    return f


# ── OSINT findings, audit log, curated findings, memory ──────────────────────────────────────

def _osint_rows(eid: str, d: str, company: str, emails: list[str]) -> list[tuple]:
    """(source, finding_type, title, data) rows for the passive OSINT section + exec report."""
    rows = [
        ("subfinder", "subdomain", f"{d} — 41 subdomains discovered",
         {"target": d, "count": 41, "sources": ["crt.sh", "subfinder", "amass"],
          "sample": [f"www.{d}", f"api.{d}", f"vpn.{d}", f"portal.{d}", f"dev.{d}"]}),
        ("crt.sh", "certificate", f"Certificate transparency — {d}",
         {"target": d, "issuer": "Let's Encrypt / DigiCert", "certs": 63,
          "wildcards": [f"*.{d}"], "recent": [f"vpn.{d}", f"sso.{d}"]}),
        ("whois", "whois", f"WHOIS — {d}",
         {"domain": d, "registrar": "Fictional Registrar LLC (DEMO)", "created": "2009-03-14",
          "expires": "2027-03-14", "registrant_org": company, "privacy": False,
          "nameservers": [f"ns1.{d}", f"ns2.{d}"]}),
        ("dehashed", "credential", f"Breached credentials referencing {d}",
         {"domain": d, "records": 128, "note": "FICTIONAL demo data — no real credentials",
          "sample": [{"email": emails[0], "password": "•••••• (hash)", "source": "demo-breach-2021"},
                     {"email": emails[1], "password": "•••••• (plain)", "source": "demo-combo-list"}]}),
        ("shodan", "exposure", f"Internet-exposed services — {company}",
         {"org": company, "hosts": 34, "notable_ports": [21, 443, 3306, 3389, 5601, 8080],
          "tags": ["expired-cert", "self-signed", "no-waf"], "note": "documentation IP ranges only"}),
        ("theHarvester", "email", f"Harvested email addresses — {d}",
         {"domain": d, "count": 18, "pattern": "{first}.{last}@" + d, "sample": emails}),
    ]
    return [(eid, s, ft, t, json.dumps(data), _ts(i)) for i, (s, ft, t, data) in enumerate(rows)]


def _audit_rows(eid: str, d: str) -> list[tuple]:
    """A few 'executed' audit rows so Commands Run / Tools Used / Timeline populate."""
    cmds = [
        (f"subfinder -d {d} -silent", d, "41 subdomains found", 0),
        (f"amass enum -passive -d {d} -timeout 5", d, "4 additional hosts (hr, fleet, warehouse, nagios)", 0),
        (f"whois {d}", d, "Domain created 2009-03-14; registrar Fictional Registrar LLC (DEMO)", 0),
        (f"dnstwist --registered {d}", d, "2 look-alikes registered (typosquat, homoglyph)", 0),
        (f"theHarvester -d {d} -b all", d, "18 emails, 41 hosts", 0),
        (f"httpx-toolkit -l hosts.txt -sc -title -td -json", d, "35 live web hosts", 0),
        (f"gowitness scan file -f live.txt --screenshot-path shots/", d, "29 screenshots captured", 0),
        (f"nmap -sT -Pn -T3 --top-ports 100 -iL live.txt", d, "open: 80,443,3306,3389,8080", 0),
        (f"nmap -sS -sV -O -Pn -p- --script default,vuln vpn.{d}", f"vpn.{d}", "FortiOS 6.0.4; CVE-2018-13379 flagged", 0),
        (f"wafw00f https://www.{d}", f"www.{d}", "No WAF detected on edge", 0),
        (f"ffuf -u https://legacy-erp.{d}/FUZZ -w common.txt -mc 200,301", f"legacy-erp.{d}", ".git/ [200] · config.bak [200] · phpinfo.php [200]", 0),
        (f"nuclei -l selected.txt -tags cve,exposure -rate-limit 60", d, "13 findings across 6 hosts", 0),
    ]
    out = []
    for i, (cmd, tgt, output, ec) in enumerate(cmds):
        out.append((eid, "executed", "recon", cmd, tgt, output, ec, "203.0.113.7", _ts(i * 3)))
    return out


def _finding_rows(eid: str, findings: list[tuple]) -> list[tuple]:
    """(attack_id, title, description, severity) → curated findings rows."""
    return [(eid, atk, title, desc, sev, _ts(i)) for i, (atk, title, desc, sev) in enumerate(findings)]


CANNAE_FINDINGS = [
    ("T1190", "Exposed Jenkins with weak authentication",
     "jenkins.barca-logistics.example exposes a Jenkins dashboard (self-signed TLS) reachable from the "
     "internet with default/weak credentials and an accessible /script console — remote code execution risk.",
     "critical"),
    ("T1190", "Exchange OWA vulnerable to ProxyLogon (CVE-2021-26855)",
     "owa.barca-logistics.example runs an Exchange build fingerprinted as vulnerable to ProxyLogon, "
     "a pre-auth SSRF chain leading to RCE.", "critical"),
    ("T1133", "Fortinet SSL-VPN path traversal (CVE-2018-13379)",
     "vpn.barca-logistics.example is a FortiGate SSL-VPN exposing the CVE-2018-13379 pre-auth file-read, "
     "which discloses VPN session credentials.", "critical"),
    ("T1078", "Legacy ERP over cleartext HTTP with expired TLS",
     "legacy-erp.barca-logistics.example serves a login portal over HTTP (PHP 5.3, EOL) with an expired, "
     "self-signed certificate on the HTTPS port and phpinfo() exposed.", "high"),
    ("T1210", "Domain controller with SMB signing disabled (NTLM-relay path)",
     "dc01.barca-logistics.example (Windows Server 2016) advertises SMB message-signing as disabled and "
     "exposes NETLOGON/SYSVOL plus a readable share over a null session — an NTLM-relay route to domain "
     "footholds, and Zerologon (CVE-2020-1472) exposure on the Netlogon channel.", "high"),
    ("T1021", "RDP gateway exposed to BlueKeep (CVE-2019-0708)",
     "remote.barca-logistics.example (RD Web Access / Windows Server 2012 R2) exposes RDP with NLA not "
     "enforced, matching the BlueKeep pre-auth RCE signature.", "high"),
    ("T1552", "CI/CD secrets leaked in GitLab job logs",
     "gitlab.barca-logistics.example exposes public repositories and CI job logs that leak a deploy token "
     "and a container-registry password — reusable credentials for the build pipeline.", "high"),
    ("T1190", "Internet-reachable MySQL 5.5 on the legacy ERP host",
     "legacy-erp.barca-logistics.example answers on 3306 with an unauthenticated MySQL 5.5.68 banner and a "
     "readable /.git/ source tree, widening the compromise beyond the web tier.", "medium"),
    ("T1213", "End-of-life SharePoint 2013 intranet exposed",
     "intranet.barca-logistics.example runs SharePoint 2013 on IIS 8.5 (EOL, no vendor patches) with a "
     "self-signed cert — an unmaintained document store reachable from the perimeter.", "medium"),
    ("T1552", "Database dump discoverable via Wayback history",
     "Historic crawl data references https://www.barca-logistics.example/backup/db.sql and a legacy "
     "config.php.bak — potential credential/data disclosure from stale artifacts.", "medium"),
    ("T1590", "Weak email authentication (SPF ~all, DMARC p=none)",
     "barca-logistics.example publishes SPF with a softfail (~all) and DMARC p=none (monitor only), so the "
     "domain is spoofable for phishing against staff and customers.", "low"),
    ("T1583", "Look-alike typosquat domain registered",
     "barca-1ogistics.example (l→1) resolves to an unrelated host — a registered look-alike suitable for "
     "credential-phishing or brand abuse against Barca customers.", "low"),
    ("T1596", "Internal hostnames leaked via certificate transparency",
     "crt.sh enumeration reveals internal service subdomains (vpn, sso, jenkins) ahead of any active scan.",
     "low"),
]

ZAMA_FINDINGS = [
    ("T1190", "Grafana anonymous access + plugin path traversal",
     "grafana-uat.metellus-financial.example (no WAF) allows anonymous dashboard access and is fingerprinted "
     "for a plugin path-traversal — exposes datasource credentials.", "critical"),
    ("T1078", "Admin console reachable from the internet, JWT alg=none",
     "admin.metellus-financial.example returns 403 at the edge but the admin API accepts JWTs signed with "
     "alg=none, enabling authentication bypass.", "high"),
    ("T1530", "Public S3 backup bucket",
     "s3-backups.metellus-financial.example lists an open /backups index on an S3 origin with no WAF — "
     "potential data exposure.", "high"),
    ("T1190", "Swagger/OpenAPI spec exposed on payments API",
     "payments-api.metellus-financial.example exposes its OpenAPI spec, mapping the full payments attack surface.",
     "medium"),
    ("T1608", "UAT/DEV environments outside WAF coverage",
     "kyc-uat, dev, uat and kibana-dev sit on AWS origins without the Cloudflare WAF the production estate uses, "
     "so they are directly reachable.", "medium"),
    ("T1584", "Subdomain takeover on a dangling CNAME",
     "blog.metellus-financial.example is a CNAME to a deprovisioned SaaS bucket that returns a claimable "
     "'NoSuchBucket' response — an attacker can register it and serve content from a Metellus subdomain "
     "(phishing, cookie theft, OAuth-redirect abuse).", "high"),
    ("T1552", "Secrets committed in the front-end JavaScript bundle",
     "app.metellus-financial.example ships a webpack bundle containing a hard-coded third-party API key and "
     "a Segment write key, harvestable by any visitor from the static assets.", "medium"),
    ("T1190", "Permissive CORS on the authentication API",
     "login.metellus-financial.example reflects arbitrary Origins with Access-Control-Allow-Credentials: true, "
     "letting a malicious site read authenticated responses on the user's behalf.", "medium"),
    ("T1213", "Kibana (dev) exposes indexed application logs",
     "kibana-dev.metellus-financial.example (no WAF, self-signed) serves an unauthenticated Kibana with "
     "indexed logs that include request bodies and email addresses.", "medium"),
    ("T1589", "Staff identities and email pattern harvestable via OSINT",
     "theHarvester/EDGAR/LinkedIn expose the {first}.{last}@ email format plus named engineering and security "
     "leadership — a ready target list for spear-phishing the non-prod access holders.", "low"),
]


# ── OSINT run (findings_json events) — drives BOTH the Executive report and the Full report ───
# The report renderers aggregate osint_runs.findings_json (an array of {check, data} events, the
# passive-scan event shape). Each `check` name below is one _aggregate_findings understands.

def _ev(check: str, **data) -> dict:
    return {"check": check, "data": data}


def _cc(cid: str, cvss: float, sev: str, kev: bool, summary: str = "") -> dict:
    """A cve_correlate CVE entry (the report reads cve_id/cvss/severity/kev/summary per CVE)."""
    return {"cve_id": cid, "cvss": cvss, "severity": sev, "kev": kev, "summary": summary}


def _osint_run_row(eid: str, target: str, events: list[dict], next_steps: list[str]) -> tuple:
    return (eid, target, "passive", "complete", json.dumps(events), json.dumps(next_steps),
            _ts(0), _ts(28))


def _cannae_events() -> list[dict]:
    d = "barca-logistics.example"
    subs = ["www", "mail", "owa", "vpn", "remote", "portal", "tracking", "api", "hr", "fleet",
            "warehouse", "shop", "careers", "blog", "ftp", "jenkins", "gitlab", "staging", "dev",
            "nagios", "sharepoint", "intranet"]
    with_ip = [("www", "192.0.2.10"), ("owa", "192.0.2.34"), ("vpn", "192.0.2.40"),
               ("jenkins", "192.0.2.31"), ("gitlab", "192.0.2.32"), ("portal", "192.0.2.20"),
               ("api", "192.0.2.22"), ("legacy-erp", "192.0.2.51"), ("remote", "192.0.2.41")]
    return [
        _ev("cert_transparency", subdomains=[f"{s}.{d}" for s in subs], wildcards=[f"*.{d}"],
            certs=63),
        _ev("subfinder", subdomains=[{"host": f"{s}.{d}", "ip": ip} for s, ip in with_ip]),
        _ev("amass", subdomains=[f"{s}.{d}" for s in ("hr", "fleet", "warehouse", "nagios")]),
        _ev("dns", records={"A": ["192.0.2.10"], "MX": [f"mail.{d}"], "NS": [f"ns1.{d}", f"ns2.{d}"],
                            "TXT": ["v=spf1 include:_spf.barca-logistics.example ~all"]}),
        _ev("whois", parsed={"registrar": "Fictional Registrar LLC (DEMO)", "created": "2009-03-14",
                             "expires": "2027-03-14", "registrant_org": "Barca Logistics",
                             "name_servers": [f"ns1.{d}", f"ns2.{d}"], "country": "US"}),
        _ev("rdap", found=True, emails=[f"hostmaster@{d}"], registrar="Fictional Registrar LLC (DEMO)",
            created="2009-03-14", statuses=["client transfer prohibited"]),
        _ev("reverse_whois", domains=["barca-freight.example", "barcalogistics-cargo.example"]),
        _ev("theharvester",
            hosts=[{"host": f"{s}.{d}", "ip": ip} for s, ip in with_ip[:5]],
            emails=[f"j.almeida@{d}", f"s.okonkwo@{d}", f"m.rossi@{d}", f"hr@{d}", f"it-support@{d}"]),
        _ev("people", email_format="{first-initial}.{last}@" + d, people=[
            {"name": "Javier Almeida", "title": "CIO", "source": "SEC EDGAR", "emails": [f"j.almeida@{d}"]},
            {"name": "Sarah Okonkwo", "title": "Head of IT Operations", "source": "LinkedIn (OSINT)",
             "emails": [f"s.okonkwo@{d}"]},
            {"name": "Marco Rossi", "title": "DevOps Lead", "source": "GitHub", "emails": [f"m.rossi@{d}"]}]),
        _ev("mail_auth", domain=d, spf="v=spf1 include:_spf.barca-logistics.example ~all",
            dmarc_policy="none", dkim=["default"],
            issues=["SPF uses ~all (softfail) not -all", "DMARC policy p=none (monitor only)"]),
        _ev("tls", san_hosts=[f"www.{d}", f"portal.{d}", f"tracking.{d}", f"*.{d}"]),
        _ev("port_scan", open_ports=[
            {"port": 443, "banner": "nginx"}, {"port": 8080, "banner": "Jetty(9.4.43) — Jenkins"},
            {"port": 50000, "banner": "Jenkins JNLP agent"}, {"port": 3389, "banner": "MS RDP"},
            {"port": 3306, "banner": "MySQL 5.5.68"}, {"port": 21, "banner": "vsftpd 3.0.2"},
            {"port": 25, "banner": "Microsoft ESMTP"}, {"port": 445, "banner": "Windows SMB (signing disabled)"},
            {"port": 389, "banner": "Microsoft AD LDAP (barca.local)"}, {"port": 5060, "banner": "Asterisk SIP"}]),
        _ev("http_probe", best={"url": f"https://jenkins.{d}", "status": 403,
            "title": "Dashboard [Jenkins]", "technologies": ["Jenkins", "Java", "Jetty"]}),
        _ev("http_probe", best={"url": f"https://owa.{d}", "status": 200, "title": "Outlook Web App",
            "technologies": ["IIS", "ASP.NET", "Exchange"]}),
        _ev("common_paths", found=[{"path": "/.git/HEAD", "status": 200},
            {"path": "/phpinfo.php", "status": 200}, {"path": "/config.bak", "status": 200},
            {"path": "/server-status", "status": 200}]),
        _ev("nuclei", findings=[
            {"name": "Exchange ProxyLogon (CVE-2021-26855) likely", "severity": "critical",
             "matched-at": f"https://owa.{d}"},
            {"name": "FortiOS SSL-VPN path traversal (CVE-2018-13379)", "severity": "critical",
             "matched-at": f"https://vpn.{d}"},
            {"name": "Jenkins script console exposed", "severity": "high", "matched-at": f"https://jenkins.{d}"},
            {"name": "SMB signing disabled / null-session shares (MS-critical)", "severity": "high",
             "matched-at": f"smb://dc01.{d}:445"},
            {"name": "RDP BlueKeep (CVE-2019-0708) signature — NLA not enforced", "severity": "high",
             "matched-at": f"rdp://remote.{d}:3389"},
            {"name": "GitLab CI job logs leak deploy token + registry password", "severity": "high",
             "matched-at": f"https://gitlab.{d}/barca/deploy/-/jobs"},
            {"name": "MySQL 5.5 reachable from the internet", "severity": "high",
             "matched-at": f"mysql://legacy-erp.{d}:3306"},
            {"name": "phpinfo() disclosure", "severity": "low", "matched-at": f"http://legacy-erp.{d}"}]),
        _ev("cve_correlate", products=[
            {"product": "Microsoft Exchange", "version": "2016 CU18", "cves": [
                _cc("CVE-2021-26855", 9.8, "critical", True, "ProxyLogon pre-auth SSRF"),
                _cc("CVE-2021-27065", 7.8, "high", True, "Exchange post-auth arbitrary file write")]},
            {"product": "Fortinet FortiOS", "version": "6.0.4", "cves": [
                _cc("CVE-2018-13379", 9.8, "critical", True, "SSL-VPN pre-auth path traversal")]},
            {"product": "Apache HTTP Server", "version": "2.2.15", "cves": [
                _cc("CVE-2014-0160", 7.5, "high", False, "Heartbleed memory disclosure"),
                _cc("CVE-2016-2107", 5.9, "medium", False, "OpenSSL padding-oracle")]}]),
        _ev("shodan", configured=True, ip="192.0.2.40", org="Barca Logistics",
            ports=[443, 10443], hostnames=[f"vpn.{d}"], vulns=["CVE-2018-13379"],
            tags=["vpn", "fortinet"]),
        _ev("shodan", configured=True, ip="192.0.2.34", org="Barca Logistics",
            ports=[25, 443, 587], hostnames=[f"owa.{d}", f"mail.{d}"], vulns=["CVE-2021-26855"],
            tags=["exchange", "owa"]),
        _ev("breach_creds", sources=["Dehashed (DEMO)", "HIBP (DEMO)"], match="domain", results=[
            {"email": f"j.almeida@{d}",
             "dehashed": [{"email": f"j.almeida@{d}", "password": "Summer2021!", "hash": "",
                           "database": "demo-collection-1", "year": "2021"}],
             "hibp": [{"name": "DemoBreach2019", "year": "2019"}]},
            {"email": f"s.okonkwo@{d}",
             "dehashed": [{"email": f"s.okonkwo@{d}", "password": "", "hash": "$2a$10$…(bcrypt)",
                           "database": "demo-combo-2", "year": "2022"}], "hibp": []}]),
        _ev("dnstwist", registered=[
            {"domain": "barca-1ogistics.example", "dns_a": "203.0.113.200", "note": "typosquat (l→1)"},
            {"domain": "barcalogistlcs.example", "dns_a": "", "note": "registered, no A record"}]),
        _ev("wayback", urls=[{"url": f"https://www.{d}/old"}],
            sensitive=[{"url": f"https://www.{d}/backup/db.sql", "reason": "database dump path"},
                       {"url": f"https://legacy-erp.{d}/admin/config.php.bak", "reason": "backup config"}]),
    ]


def _zama_events() -> list[dict]:
    d = "metellus-financial.example"
    subs = ["www", "app", "api", "login", "sso", "dashboard", "admin", "payments-api", "docs",
            "status", "mobile-api", "assets", "cdn", "kyc-uat", "grafana-uat", "kibana-dev",
            "dev", "uat", "s3-backups", "vault"]
    with_ip = [("www", "198.51.100.5"), ("app", "198.51.100.6"), ("api", "198.51.100.7"),
               ("login", "198.51.100.10"), ("admin", "198.51.100.20"), ("grafana-uat", "203.0.113.30"),
               ("payments-api", "198.51.100.11"), ("s3-backups", "203.0.113.12")]
    return [
        _ev("cert_transparency", subdomains=[f"{s}.{d}" for s in subs], wildcards=[f"*.{d}"],
            certs=88),
        _ev("subfinder", subdomains=[{"host": f"{s}.{d}", "ip": ip} for s, ip in with_ip]),
        _ev("amass", subdomains=[f"{s}.{d}" for s in ("vault", "kyc-uat", "kibana-dev", "uat")]),
        _ev("dns", records={"A": ["198.51.100.5"], "MX": ["aspmx.l.google.com"],
                            "NS": ["ns-cloud-a1.example", "ns-cloud-a2.example"],
                            "TXT": ["v=spf1 include:_spf.google.com include:amazonses.com -all"]}),
        _ev("whois", parsed={"registrar": "Fictional Registrar LLC (DEMO)", "created": "2018-06-02",
                             "expires": "2028-06-02", "registrant_org": "Metellus Financial",
                             "name_servers": ["ns-cloud-a1.example", "ns-cloud-a2.example"],
                             "privacy": True, "country": "US"}),
        _ev("rdap", found=True, emails=[f"abuse@{d}"], registrar="Fictional Registrar LLC (DEMO)",
            created="2018-06-02", statuses=["client transfer prohibited"]),
        _ev("msft", uses_m365=True, tenant="metellus.onmicrosoft.com", federation="Okta",
            domains=[d, "metellus.onmicrosoft.com"]),
        _ev("theharvester",
            hosts=[{"host": f"{s}.{d}", "ip": ip} for s, ip in with_ip[:5]],
            emails=[f"a.rossi@{d}", f"priya.nair@{d}", f"security@{d}", f"devops@{d}"]),
        _ev("people", email_format="{first}.{last}@" + d, people=[
            {"name": "Alessandro Rossi", "title": "CISO", "source": "SEC EDGAR", "emails": [f"a.rossi@{d}"]},
            {"name": "Priya Nair", "title": "VP Engineering", "source": "LinkedIn (OSINT)",
             "emails": [f"priya.nair@{d}"]},
            {"name": "Daniel Kim", "title": "Cloud Platform Lead", "source": "GitHub", "emails": [f"d.kim@{d}"]}]),
        _ev("mail_auth", domain=d, spf="v=spf1 include:_spf.google.com include:amazonses.com -all",
            dmarc_policy="reject", dkim=["google", "amazonses"],
            issues=["Strong: SPF -all, DMARC p=reject, DKIM present"]),
        _ev("tls", san_hosts=[f"www.{d}", f"app.{d}", f"api.{d}", f"login.{d}", f"*.{d}"]),
        _ev("port_scan", open_ports=[
            {"port": 443, "banner": "cloudflare"}, {"port": 3000, "banner": "Grafana 8.3.0"},
            {"port": 5601, "banner": "Kibana 7.10"}]),
        _ev("http_probe", best={"url": f"https://grafana-uat.{d}", "status": 200, "title": "Grafana",
            "technologies": ["Grafana", "nginx"]}),
        _ev("http_probe", best={"url": f"https://admin.{d}", "status": 403, "title": "Admin Console",
            "technologies": ["nginx", "React"]}),
        _ev("common_paths", found=[{"path": "/api/datasources", "status": 200},
            {"path": "/actuator/env", "status": 200}, {"path": "/v2/swagger.json", "status": 200},
            {"path": "/backups/", "status": 200}]),
        _ev("nuclei", findings=[
            {"name": "Grafana anonymous access enabled", "severity": "high", "matched-at": f"https://grafana-uat.{d}"},
            {"name": "Grafana plugin path traversal", "severity": "critical", "matched-at": f"https://grafana-uat.{d}"},
            {"name": "JWT accepts alg=none", "severity": "high", "matched-at": f"https://admin.{d}"},
            {"name": "Swagger/OpenAPI spec exposed", "severity": "medium", "matched-at": f"https://payments-api.{d}"},
            {"name": "Public S3 bucket directory listing", "severity": "high", "matched-at": f"https://s3-backups.{d}"},
            {"name": "Subdomain takeover — claimable NoSuchBucket (dangling CNAME)", "severity": "high",
             "matched-at": f"https://blog.{d}"},
            {"name": "CI build logs leak AWS key + registry password", "severity": "high",
             "matched-at": f"https://ci.{d}/-/jobs"},
            {"name": "Permissive CORS with credentials on auth API", "severity": "medium",
             "matched-at": f"https://login.{d}"},
            {"name": "Hard-coded API keys in front-end JS bundle", "severity": "medium",
             "matched-at": f"https://app.{d}/static/main.js"}]),
        _ev("cve_correlate", products=[
            {"product": "Grafana", "version": "8.3.0", "cves": [
                _cc("CVE-2021-43798", 7.5, "high", True, "Grafana plugin path traversal (arbitrary file read)")]},
            {"product": "Kibana", "version": "7.10.0", "cves": [
                _cc("CVE-2021-22132", 5.3, "medium", False, "Kibana information disclosure")]}]),
        _ev("shodan", configured=True, ip="203.0.113.30", org="Amazon AWS",
            ports=[443, 3000], hostnames=[f"grafana-uat.{d}"], vulns=["CVE-2021-43798"],
            tags=["grafana", "cloud", "self-signed"]),
        _ev("shodan", configured=True, ip="203.0.113.12", org="Amazon AWS",
            ports=[443], hostnames=[f"s3-backups.{d}"], vulns=[], tags=["s3", "public-bucket"]),
        _ev("breach_creds", sources=["Dehashed (DEMO)", "HIBP (DEMO)"], match="domain", results=[
            {"email": f"d.kim@{d}",
             "dehashed": [{"email": f"d.kim@{d}", "password": "", "hash": "5f4dcc3b…(md5)",
                           "database": "demo-devforum-2020", "year": "2020"}],
             "hibp": [{"name": "DemoDevBreach2020", "year": "2020"}]}]),
        _ev("dnstwist", registered=[
            {"domain": "metellus-financia1.example", "dns_a": "203.0.113.201", "note": "typosquat (l→1)"},
            {"domain": "rnetellus-financial.example", "dns_a": "203.0.113.202",
             "note": "homoglyph (m→rn) — phishing risk"}]),
        _ev("wayback", urls=[{"url": f"https://app.{d}/v1"}],
            sensitive=[{"url": f"https://s3-backups.{d}/backups/kyc-2023.zip", "reason": "KYC data archive"}]),
    ]


CANNAE_NEXT_STEPS = [
    "Validate ProxyLogon on owa.* and FortiGate CVE-2018-13379 on vpn.* (authenticated PoC only).",
    "Attempt authenticated access to the exposed Jenkins /script console.",
    "Password-spray recovered breach credentials against OWA (rate-limited, with client approval).",
    "Retire the legacy HTTP ERP or move it behind the VPN.",
]
ZAMA_NEXT_STEPS = [
    "Confirm Grafana anonymous access and the plugin path-traversal read on grafana-uat.*.",
    "Test the admin API JWT alg=none bypass on admin.*.",
    "Enumerate the public S3 backup bucket contents (read-only).",
    "Bring all UAT/DEV origins behind the Cloudflare WAF.",
]


def _write_memory(eid: str, content: str) -> None:
    p = Path("data/engagements") / eid / "memory.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


CANNAE_MEMORY = """# Engagement Memory — Cannae (Barca Logistics)

**FICTIONAL DEMO ENGAGEMENT — no real data.**

## Client
Barca Logistics — a mid-size international shipping & freight company. Traditional on-prem
web estate (their own AS64500 address space, documentation IPs 192.0.2.0/24). Engagement type:
external network penetration test. Current phase: exploitation.

## Scope
- Domain: barca-logistics.example (+ ~41 subdomains)
- Ranges: 192.0.2.0/24 (documentation range, stands in for the client's /24)
- Out of scope: anything not under barca-logistics.example

## Key findings so far
- **Critical:** exposed Jenkins (weak creds, /script console) on jenkins.*
- **Critical:** Exchange OWA fingerprinted for ProxyLogon (CVE-2021-26855) on owa.*
- **Critical:** FortiGate SSL-VPN path traversal (CVE-2018-13379) on vpn.*
- **High:** domain controller dc01.* with SMB signing disabled + null-session shares (NTLM-relay /
  Zerologon path) — the lateral-movement pivot off the web foothold
- **High:** RDP/BlueKeep (CVE-2019-0708) on remote.*; GitLab CI job logs leak a deploy token;
  internet-reachable MySQL 5.5 on legacy-erp.*
- **High:** legacy ERP over cleartext HTTP, EOL PHP 5.3, expired self-signed TLS
- **Medium/Low:** EOL SharePoint 2013 intranet, Wayback-exposed db.sql, weak SPF/DMARC, typosquat domain
- Estate is largely unshielded (no WAF/CDN) — origins directly reachable.

## Notes
On-prem, mostly unshielded → the stealth liveness pre-filter runs at the 'polite' profile
(passive Shodan InternetDB, no nmap fan-out). Hand-picked jenkins/owa/vpn/gitlab/legacy-erp/remote/dc01
for the loud stages. The web findings chain into an AD/lateral-movement story via dc01.
"""

ZAMA_MEMORY = """# Engagement Memory — Zama (Metellus Financial)

**FICTIONAL DEMO ENGAGEMENT — no real data.**

## Client
Metellus Financial — a cloud-native fintech / digital bank. Production estate fronted by
Cloudflare (AS13335) with AWS origins (AS16509); documentation IPs 198.51.100.0/24 and
203.0.113.0/24. Engagement type: red-team-style external assessment. Current phase: exploitation.

## Scope
- Domain: metellus-financial.example (+ ~38 subdomains)
- Ranges: 198.51.100.0/24, 203.0.113.0/24 (documentation ranges)
- Rules: production is WAF-fronted; the weakness is the non-prod estate outside the WAF.

## Key findings so far
- **Critical:** Grafana (UAT, no WAF) anonymous access + plugin path traversal
- **High:** admin console JWT alg=none authentication bypass
- **High:** subdomain takeover on blog.* (dangling CNAME → claimable S3 bucket)
- **High:** CI host ci.* leaks an AWS key + registry password in build logs
- **High:** public S3 backup bucket (s3-backups.*)
- **Medium:** Swagger on payments-api.*, permissive CORS on login.*, secrets in the app JS bundle,
  Kibana-dev exposing indexed logs
- **Medium:** UAT/DEV/Kibana origins bypass the Cloudflare WAF

## Notes
Cloud-heavy and WAF-fronted → many origins return 403 at the edge (12 blocks logged). The real
attack surface is the non-prod hosts on bare AWS origins (ci, kibana-dev, grafana-uat) plus the
dangling-CNAME takeover on blog.*. Stealth profile 'sneaky' (passive InternetDB pre-filter).
Hand-picked login/admin/grafana-uat/payments-api/kyc-uat/ci for the loud stages.
"""


# ── synthetic placeholder screenshots (demo only) ─────────────────────────────────────────────
# Generated, clearly-synthetic browser-frame mockups keyed to each host's site type — NOT real
# captures (the demo uses non-resolving .example hosts). Gives the funnel + reports thumbnails.

def _font(size: int):
    from PIL import ImageFont
    for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                 "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"):
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _slug(host: str) -> str:
    import re
    return re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-")


def _shot_kind(otype: str, title: str) -> str:
    o = (otype or "").lower()
    t = (title or "").lower()
    if "login" in o or "sign in" in t or "portal" in o or "vpn" in t or "owa" in t or "webmail" in t:
        return "login"
    if "admin" in o or "phpmyadmin" in t or "vault" in t or "console" in t:
        return "admin"
    if "dashboard" in o or "grafana" in t or "kibana" in t or "jenkins" in t or "nexus" in t:
        return "dashboard"
    if "api" in o or "swagger" in t:
        return "api"
    if "file" in o or "index of" in t:
        return "file"
    if "marketing" in o or "info" in o:
        return "marketing"
    return "generic"


def _hit_shot_kind(path: str) -> str:
    """Pick a plausible page mockup for a content-discovery hit from its path alone."""
    p = path.lower()
    if any(k in p for k in ("login", "signin", "sign_in", "logon", "sso", "/auth")):
        return "login"
    if any(k in p for k in (".sql", ".bak", ".old", ".zip", ".env", "backup", "/uploads",
                            "/.git", "config", "id_rsa", "phpinfo")):
        return "file"
    if any(k in p for k in ("swagger", "graphql", "/api", "/v2/", "/v4/", "/json")):
        return "api"
    if any(k in p for k in ("admin", "manager", "/ecp", "console")):
        return "admin"
    if any(k in p for k in ("dashboard", "grafana", "kibana", "script", "actuator", "/remote")):
        return "dashboard"
    return "generic"


def _make_screenshot(path, host: str, title: str, kind: str, accent=(90, 70, 190)) -> None:
    from PIL import Image, ImageDraw
    W, H = 1024, 720
    img = Image.new("RGB", (W, H), (232, 234, 238))
    d = ImageDraw.Draw(img)
    # browser chrome
    d.rectangle([0, 0, W, 52], fill=(48, 50, 58))
    for i, c in enumerate([(237, 106, 94), (245, 191, 79), (100, 200, 110)]):
        d.ellipse([18 + i * 22, 20, 32 + i * 22, 34], fill=c)
    d.rounded_rectangle([104, 14, W - 20, 38], radius=12, fill=(30, 31, 37))
    d.rounded_rectangle([116, 20, 126, 32], radius=2, outline=(150, 180, 215), width=2)  # padlock body
    d.arc([117, 15, 125, 25], 180, 360, fill=(150, 180, 215), width=2)                    # shackle
    d.text((136, 19), f"https://{host}", font=_font(15), fill=(170, 200, 235))
    page = [0, 52, W, H]
    d.rectangle(page, fill=(250, 250, 252))

    def band(y, h, col):
        d.rectangle([0, y, W, y + h], fill=col)

    if kind == "login":
        d.rectangle([0, 52, W, 150], fill=accent)
        d.text((40, 90), title or host, font=_font(26), fill=(255, 255, 255))
        cx, cy = W // 2, 400
        d.rounded_rectangle([cx - 190, cy - 130, cx + 190, cy + 150], radius=14,
                            fill=(255, 255, 255), outline=(220, 222, 228), width=2)
        d.text((cx - 160, cy - 105), "Sign in", font=_font(22), fill=(40, 42, 50))
        for i, lab in enumerate(("Username", "Password")):
            yy = cy - 55 + i * 62
            d.text((cx - 160, yy - 20), lab, font=_font(13), fill=(120, 124, 132))
            d.rounded_rectangle([cx - 160, yy, cx + 160, yy + 38], radius=8,
                                fill=(244, 245, 248), outline=(214, 216, 222))
        d.rounded_rectangle([cx - 160, cy + 80, cx + 160, cy + 122], radius=8, fill=accent)
        d.text((cx - 30, cy + 92), "Log In", font=_font(16), fill=(255, 255, 255))
    elif kind == "dashboard":
        band(52, 60, (36, 38, 46))
        d.text((30, 70), title or "Dashboard", font=_font(20), fill=(235, 236, 240))
        for i in range(4):
            x = 30 + i * 245
            d.rounded_rectangle([x, 140, x + 220, 240], radius=10, fill=(255, 255, 255),
                                outline=(226, 228, 233))
            d.text((x + 18, 158), ["CPU", "MEM", "REQ/s", "ERR"][i], font=_font(13), fill=(140, 144, 152))
            d.text((x + 18, 185), ["62%", "74%", "1.2k", "0.3%"][i], font=_font(30), fill=accent)
        import random as _r
        _r.seed(host)
        for i in range(24):
            bh = 30 + _r.randint(0, 150)
            x = 40 + i * 40
            d.rectangle([x, 620 - bh, x + 26, 620], fill=(accent[0], accent[1], accent[2]))
        d.rounded_rectangle([30, 280, W - 30, 640], radius=10, outline=(226, 228, 233), width=2)
    elif kind == "admin":
        d.rectangle([0, 52, 210, H], fill=(38, 40, 48))
        for i, lab in enumerate(("Overview", "Users", "Roles", "Settings", "Logs", "Database")):
            d.text((26, 90 + i * 46), lab, font=_font(15), fill=(200, 202, 210))
        d.text((240, 80), title or "Admin Console", font=_font(22), fill=(40, 42, 50))
        for r in range(8):
            yy = 140 + r * 58
            d.rounded_rectangle([240, yy, W - 30, yy + 46], radius=6,
                                fill=(248, 249, 251) if r % 2 else (240, 242, 246))
            d.text((256, yy + 14), f"record #{1000 + r}", font=_font(13), fill=(90, 94, 102))
    elif kind == "api":
        d.rectangle(page, fill=(24, 26, 32))
        lines = ['{', '  "status": "ok",', '  "version": "2.4.1",',
                 '  "endpoints": [', '    "/v2/orders", "/v2/customers",',
                 '    "/v2/payments"', '  ],', '  "auth": "bearer"', '}']
        for i, ln in enumerate(lines):
            d.text((40, 90 + i * 34), ln, font=_font(18), fill=(150, 220, 170))
    elif kind == "file":
        d.text((30, 78), title or "Index of /", font=_font(20), fill=(40, 42, 50))
        for i, nm in enumerate(("backup.sql", "config.php.bak", "uploads/", "db_2023.zip",
                                "logs/", "id_rsa", "notes.txt")):
            yy = 130 + i * 44
            d.rectangle([40, yy + 2, 54, yy + 18], fill=(180, 184, 192))    # file glyph
            d.text((66, yy), nm, font=_font(16), fill=(70, 74, 82))
            d.line([30, yy + 32, W - 30, yy + 32], fill=(228, 230, 235))
    elif kind == "marketing":
        d.rectangle([0, 52, W, 300], fill=accent)
        d.text((50, 130), (title or host).split("—")[0].strip(), font=_font(34), fill=(255, 255, 255))
        d.text((50, 185), "Global logistics, delivered.", font=_font(18), fill=(225, 225, 245))
        for i in range(3):
            x = 50 + i * 320
            d.rounded_rectangle([x, 360, x + 280, 620], radius=10, fill=(255, 255, 255),
                                outline=(228, 230, 235))
            d.text((x + 20, 380), ["Track", "Ship", "Support"][i], font=_font(20), fill=accent)
    else:
        d.rectangle([0, 52, W, 130], fill=accent)
        d.text((40, 78), title or host, font=_font(24), fill=(255, 255, 255))
        for i in range(6):
            d.line([40, 180 + i * 40, W - 40, 180 + i * 40], fill=(224, 226, 232), width=6)
    img.save(path, "PNG")


def _seed_fuzz_shots(out_dir: Path, n: Node) -> list[dict]:
    """Demo-only: render a placeholder screenshot for each ffuf/feroxbuster discovered page on a
    selected host and return `fuzz_shots` records in the EXACT shape the /screenshot-hits endpoint
    persists ({file,url,tool,status}). Lets the 'screenshot discovered pages' feature demo with
    gowitness absent: the Scan panel's captured-pages grid, the Screens gallery and the report all
    show thumbnails. URLs are rebuilt exactly like scan_enrich.fuzz_hit_urls; deduped, capped."""
    host = n.value
    scheme = str(n.data.get("scheme") or "https").lower()
    port = n.data.get("port")
    base = f"{scheme}://{host}"
    if isinstance(port, int) and port not in (80, 443):
        base = f"{scheme}://{host}:{port}"
    shots: list[dict] = []
    seen: set[str] = set()
    for tool, key in (("ffuf", "fuzz"), ("feroxbuster", "ferox")):
        for h in (n.data.get(key) or []):
            if not isinstance(h, dict) or h.get("status") is None:
                continue                                   # only the real {path,status} hit shape
            path = str(h.get("path") or "/")
            if not path.startswith("/"):
                path = "/" + path
            url = base + path
            if url in seen:
                continue
            seen.add(url)
            fn = f"hit-{_slug(host)}-{_slug(path) or 'root'}.png"
            _make_screenshot(out_dir / fn, host + path, path, _hit_shot_kind(path))
            shots.append({"file": fn, "url": url, "tool": tool, "status": h.get("status")})
            if len(shots) >= 12:
                return shots
    return shots


def _add_screenshots(eid: str, funnel: Funnel) -> None:
    """Render a placeholder screenshot per alive node (and per extra web port) and point the node
    at it, so the demo's funnel table + report Screenshots section have thumbnails. Selected hosts
    also get placeholder screenshots of their ffuf/feroxbuster discovered pages (`fuzz_shots`)."""
    out_dir = Path("data/screenshots") / eid
    out_dir.mkdir(parents=True, exist_ok=True)
    for n in funnel.alive_nodes():
        if n.data.get("duplicate_of"):
            continue
        kind = _shot_kind(n.data.get("operator_type", ""), n.data.get("title", ""))
        fn = f"{_slug(n.value)}.png"
        _make_screenshot(out_dir / fn, n.value, n.data.get("title", ""), kind)
        n.data["screenshot"] = fn
        for p in (n.data.get("ports") or []):
            if p.get("port") == n.data.get("port"):
                p["screenshot"] = fn
                continue
            pf = f"{_slug(n.value)}-{p.get('port')}.png"
            _make_screenshot(out_dir / pf, f"{n.value}:{p.get('port')}", p.get("title", ""),
                             _shot_kind("", p.get("title", "")))
            p["screenshot"] = pf
        if n.selected:
            fuzz_shots = _seed_fuzz_shots(out_dir, n)
            if fuzz_shots:
                n.data["fuzz_shots"] = fuzz_shots


# ════════════════════════════════════════════════════════════════════════════════════════════
# TREBIA — Gisco Health: healthcare patient-portal SaaS. A focused WEB-APP test — narrow scope,
# deep on the one application (OWASP WSTG / Top 10 / ASVS). Cloud-hosted, prod behind Cloudflare.
# ════════════════════════════════════════════════════════════════════════════════════════════
def build_trebia() -> Funnel:
    d = "gisco-health.example"
    f = Funnel(TREBIA, stealth_profile="polite")
    f.total_requests, f.total_blocks = 2417, 2
    cf = {"net_org": "Cloudflare, Inc.", "net_asn": "AS13335", "hosting": "cloud",
          "cdn": True, "cdn_name": "cloudflare", "waf": "Cloudflare"}
    aws = {"net_org": "Amazon.com, Inc.", "net_asn": "AS16509", "hosting": "cloud"}

    nodes: list[Node] = []

    # The application under test — the SPA front end (selected, carried deep) -------------------
    nodes.append(_node(f"app.{d}", H, DEEP, selected=True, data={
        **cf, "ip": "198.51.100.60", "scheme": "https", "http_status": 200,
        "title": "Gisco Health — Patient Portal", "server": "cloudflare",
        "technologies": ["Cloudflare", "Next.js", "React", "Node.js"], "login_panel": True,
        "operator_type": "Login Portal", "fingerprints": [_fp("Gisco Patient Portal", "authentication")],
        "tls": {"protocol": "TLSv1.3", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "Permissions-Policy"),
        "shodan": _shodan("198.51.100.60", "Cloudflare", [443], ["cloudflare", "waf", "spa"]),
        "nuclei": {"count": 4, "findings": [
            {"template": "reflected-xss", "severity": "high", "name": "Reflected XSS in /search?q="},
            {"template": "stored-xss", "severity": "critical", "name": "Stored XSS in patient message body"},
            {"template": "missing-csp", "severity": "low", "name": "Content-Security-Policy not enforced"},
            {"template": "clickjacking", "severity": "low", "name": "Page framable (no X-Frame-Options)"}]},
        "paths": ["/login", "/patient/dashboard", "/messages", "/_next/static", "/api"],
        "fuzz": ["/patient/records", "/admin"],
        "os": "(cloud — no host OS)",
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "cloudflare", "version": "",
             "scripts": [{"id": "http-title", "output": "Gisco Health — Patient Portal"}]}]}))

    # The API tier — REST + GraphQL behind the same app (selected) ------------------------------
    nodes.append(_node(f"api.{d}", H, DEEP, selected=True, data={
        **aws, "ip": "203.0.113.60", "scheme": "https", "http_status": 401, "title": "",
        "server": "nginx", "technologies": ["nginx", "Express", "GraphQL", "Node.js"],
        "operator_type": "API / Service", "fingerprints": [_fp("GraphQL API", "api surface")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "X-Content-Type-Options"),
        "shodan": _shodan("203.0.113.60", "Amazon AWS", [443], ["api", "graphql", "no-waf"]),
        "nuclei": {"count": 5, "findings": [
            {"template": "graphql-introspection", "severity": "medium",
             "name": "GraphQL introspection enabled (full schema disclosed)"},
            {"template": "idor-bola", "severity": "critical",
             "name": "BOLA/IDOR — /v1/patients/{id} returns any patient record"},
            {"template": "jwt-alg-confusion", "severity": "high",
             "name": "JWT RS256→HS256 algorithm confusion accepted"},
            {"template": "swagger-exposed", "severity": "medium", "name": "Swagger/OpenAPI spec public"},
            {"template": "no-rate-limit", "severity": "medium", "name": "No rate limit on /v1/auth/login"}]},
        "paths": ["/graphql", "/v1/patients", "/v1/auth/login", "/swagger.json", "/.env"],
        "fuzz": ["/v1/admin", "/v1/billing"],
        "open_ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "nginx", "version": "1.24.0"}]}))

    # Clinician admin panel (selected) ---------------------------------------------------------
    nodes.append(_node(f"admin.{d}", H, DEEP, selected=True, data={
        **aws, "ip": "203.0.113.61", "scheme": "https", "http_status": 200,
        "title": "Gisco Clinician Console — Sign In", "server": "nginx",
        "technologies": ["nginx", "React"], "login_panel": True, "operator_type": "Admin Panel",
        "fingerprints": [_fp("Clinician Admin Console", "admin interface")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "Strict-Transport-Security"),
        "shodan": _shodan("203.0.113.61", "Amazon AWS", [443], ["admin", "no-waf"]),
        "nuclei": {"count": 2, "findings": [
            {"template": "admin-panel-exposed", "severity": "high", "name": "Clinician console internet-reachable"},
            {"template": "verbose-error", "severity": "medium", "name": "Stack trace leaks framework + paths"}]},
        "paths": ["/admin/login", "/admin/patients", "/admin/audit"],
        "open_ports": [{"port": 443, "service": "https"}]}))

    # Staging: nmap done (Ports), nuclei pending — debug build with an exposed .env --------------
    nodes.append(_node(f"staging.{d}", H, PORTS, selected=True, data={
        **aws, "ip": "203.0.113.62", "scheme": "https", "http_status": 200,
        "title": "Gisco Portal [STAGING]", "server": "nginx",
        "technologies": ["nginx", "Next.js", "Node.js"], "login_panel": True,
        "operator_type": "Dev / Staging",
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
        "security": _sec("Content-Security-Policy", "X-Frame-Options", "Permissions-Policy"),
        "shodan": _shodan("203.0.113.62", "Amazon AWS", [443, 3000],
                          ["staging", "no-waf", "self-signed", "debug"]),
        "paths": ["/.env", "/_next/static/chunks", "/api/debug"],
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "nginx", "version": "1.24.0",
             "scripts": [{"id": "http-title", "output": "Gisco Portal [STAGING]"}]},
            {"port": 3000, "proto": "tcp", "service": "http", "product": "Node.js Express", "version": ""}]}))

    # Fingerprinted alive cohort (supporting surface) ------------------------------------------
    fp_hosts = [
        (f"www.{d}", "198.51.100.55", 200, "Gisco Health — Modern Care, Online",
         "cloudflare", ["Cloudflare", "Next.js", "React"], False, "Marketing / Info", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.55", "Cloudflare", [443], ["cloudflare", "waf"])),
        (f"book.{d}", "198.51.100.56", 200, "Book an Appointment",
         "cloudflare", ["Cloudflare", "React"], True, "Login Portal", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.56", "Cloudflare", [443], ["cloudflare", "waf"])),
        (f"docs.{d}", "198.51.100.57", 200, "Gisco Developer & API Docs",
         "cloudflare", ["Cloudflare", "Docusaurus"], False, "Marketing / Info", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.57", "Cloudflare", [443], ["cloudflare"])),
        (f"status.{d}", "198.51.100.58", 200, "Gisco Status",
         "cloudflare", ["Cloudflare", "Statuspage"], False, "Marketing / Info", cf,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec(),
         _shodan("198.51.100.58", "Cloudflare", [443], ["cloudflare"])),
        (f"assets.{d}", "203.0.113.63", 200, "",
         "AmazonS3", ["Amazon S3", "CloudFront"], False, "File / Storage", aws,
         {"protocol": "TLSv1.3", "expired": False, "self_signed": False}, _sec("Content-Security-Policy"),
         _shodan("203.0.113.63", "Amazon AWS", [443], ["s3", "cloudfront"])),
        (f"legacy-portal.{d}", "203.0.113.64", 200, "Gisco Patient Portal (Classic)",
         "Apache/2.4.29", ["Apache", "PHP/7.2", "jQuery"], True, "Login Portal", aws,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("Content-Security-Policy", "X-Frame-Options"),
         _shodan("203.0.113.64", "Amazon AWS", [443], ["php", "eol", "no-waf"])),
    ]
    # Prod content is Cloudflare-fronted via the `cf` base; the static asset host rides CloudFront
    # (content delivery only — no WAF, so scores are unchanged).
    cdn_front = {f"assets.{d}": "cloudfront"}
    for (v, ip, st, title, srv, tech, login, otype, base, tls, sec, shod) in fp_hosts:
        data = {**base, "ip": ip, "scheme": "https", "http_status": st, "title": title,
                "server": srv, "technologies": tech, "tls": tls, "security": sec, "shodan": shod}
        if login:
            data["login_panel"] = True
        if otype:
            data["operator_type"] = otype
        if v in cdn_front:
            data["cdn"] = True
            data["cdn_name"] = cdn_front[v]
        nodes.append(_node(v, H, FP, data))

    # Eliminated: resolve (dead DNS) -----------------------------------------------------------
    for sub in ("old-app", "test-portal", "beta", "v1-api"):
        nodes.append(_node(f"{sub}.{d}", H, None, {}, elim_stage=Stage.RESOLVE,
                           elim_reason="no DNS resolution"))
    # Eliminated: liveness ---------------------------------------------------------------------
    nodes.append(_node(f"mx.{d}", H, None, {**aws, "ip": "203.0.113.65"},
                       elim_stage=Stage.LIVENESS, elim_reason="no HTTP/S response"))
    # Eliminated: select (parked — operator drops parked pages by hand) ------------------------
    nodes.append(_node(f"promo.{d}", H, None, {**cf, "ip": "198.51.100.59", "scheme": "https",
                       "http_status": 200, "title": "Coming soon", "server": "cloudflare"},
                       elim_stage=Stage.SELECT, elim_reason="parked/empty page"))

    for n in nodes:
        f.nodes[n.value] = n
    return f


# ════════════════════════════════════════════════════════════════════════════════════════════
# TRASIMENE — Hanno Industrial: manufacturing. A broad VULNERABILITY ASSESSMENT — breadth over
# depth, NON-exploitative (Tier 1). Version-detection + CVE correlation drives a CVSS-graded
# inventory (NIST SP 800-115 / CVSS v4.0), no exploitation. Large, flat, EOL-heavy estate.
# ════════════════════════════════════════════════════════════════════════════════════════════
def build_trasimene() -> Funnel:
    d = "hanno-industrial.example"
    f = Funnel(TRASIMENE, stealth_profile="polite")
    f.total_requests, f.total_blocks = 3960, 0
    onp = {"net_org": "Hanno Industrial AS64510", "net_asn": "AS64510", "hosting": "on-prem"}
    ext = {"net_org": "Hanno Industrial AS64510", "net_asn": "AS64510", "hosting": "on-prem"}

    def op(ip, base=None):
        return {**(base or onp), "ip": ip}

    nodes: list[Node] = []

    # Highest-severity assets — carried to PORTS (nmap -sV -O → CVE correlation). NON-exploitative:
    # these are *identified* as vulnerable via version detection, never exploited (Tier-1 ceiling).
    nodes.append(_node(f"dc01.{d}", H, PORTS, selected=True, data={
        **op("10.10.1.10"), "scheme": "", "http_status": 0, "title": "",
        "server": "", "technologies": ["Windows Server 2012 R2", "Active Directory", "SMB"],
        "operator_type": None, "fingerprints": [_fp("Windows Domain Controller", "infrastructure")],
        "security": _sec(),
        "shodan": _shodan("10.10.1.10", "Hanno Industrial", [88, 135, 139, 389, 445, 3389],
                          ["windows", "smbv1", "domain-controller"],
                          "CVE-2020-1472", "CVE-2017-0144"),
        "os": "Windows Server 2012 R2 (96%)",
        "open_ports": [
            {"port": 445, "proto": "tcp", "service": "microsoft-ds", "product": "Windows SMB", "version": "",
             "scripts": [{"id": "smb-protocols", "output": "SMBv1 ENABLED (dangerous)"},
                         {"id": "smb-vuln-ms17-010", "output": "VULNERABLE: MS17-010 (EternalBlue) — detection only"}]},
            {"port": 389, "proto": "tcp", "service": "ldap", "product": "Microsoft AD LDAP", "version": ""},
            {"port": 3389, "proto": "tcp", "service": "ms-wbt-server", "product": "Microsoft Terminal Services", "version": ""}],
        "host_scripts": [{"id": "smb-os-discovery", "output": "OS: Windows Server 2012 R2 · Domain: HANNO"}]}))

    nodes.append(_node(f"exchange.{d}", H, PORTS, selected=True, data={
        **op("10.10.1.20"), "scheme": "https", "http_status": 200, "title": "Outlook Web App",
        "server": "Microsoft-IIS/8.5", "technologies": ["IIS", "Exchange 2013", "ASP.NET"],
        "login_panel": True, "operator_type": "Login Portal",
        "fingerprints": [_fp("Microsoft Exchange 2013", "authentication")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("10.10.1.20", "Hanno Industrial", [25, 443, 587],
                          ["exchange", "eol"], "CVE-2021-34473"),
        "os": "Windows Server 2012 (92%)",
        "open_ports": [
            {"port": 443, "proto": "tcp", "service": "https", "product": "Microsoft IIS httpd", "version": "8.5",
             "scripts": [{"id": "http-title", "output": "Outlook Web App"}]},
            {"port": 25, "proto": "tcp", "service": "smtp", "product": "Microsoft Exchange smtpd", "version": ""}]}))

    nodes.append(_node(f"vpn.{d}", H, PORTS, selected=True, data={
        **op("198.51.100.70", ext), "scheme": "https", "http_status": 200, "title": "Citrix Gateway",
        "server": "", "technologies": ["Citrix ADC (NetScaler)"], "login_panel": True,
        "operator_type": "Login Portal", "fingerprints": [_fp("Citrix ADC Gateway", "remote access")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
        "security": _sec("Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"),
        "shodan": _shodan("198.51.100.70", "Hanno Industrial", [443],
                          ["citrix", "netscaler"], "CVE-2019-19781"),
        "open_ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "Citrix NetScaler", "version": ""}]}))

    nodes.append(_node(f"wiki.{d}", H, PORTS, selected=True, data={
        **op("10.10.2.10"), "scheme": "https", "http_status": 200, "title": "Hanno Confluence",
        "server": "nginx", "technologies": ["Atlassian Confluence", "Java", "nginx"],
        "login_panel": True, "operator_type": "Login Portal",
        "fingerprints": [_fp("Atlassian Confluence", "collaboration")],
        "tls": {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
        "security": _sec("Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("10.10.2.10", "Hanno Industrial", [443, 8090],
                          ["confluence", "self-signed"], "CVE-2022-26134"),
        "open_ports": [{"port": 8090, "proto": "tcp", "service": "http", "product": "Atlassian Confluence", "version": "7.13.0"}]}))

    nodes.append(_node(f"print.{d}", H, PORTS, selected=True, data={
        **op("10.10.2.20"), "scheme": "http", "http_status": 200, "title": "PaperCut MF",
        "server": "", "technologies": ["PaperCut MF", "Java"], "login_panel": True,
        "operator_type": "Admin Panel", "fingerprints": [_fp("PaperCut Print Management", "admin interface")],
        "security": _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"),
        "shodan": _shodan("10.10.2.20", "Hanno Industrial", [9191, 9192, 515],
                          ["papercut", "printing"], "CVE-2023-27350", "CVE-2021-34527"),
        "open_ports": [{"port": 9191, "proto": "tcp", "service": "http", "product": "PaperCut MF", "version": "22.0.4"}]}))

    # Fingerprinted alive cohort — the broad estate. Each carries an EOL/unpatched product and its
    # correlated CVE(s); the CVSS grader sorts the whole inventory. (login,otype,cves...) --------
    fp_hosts = [
        (f"www.{d}", "198.51.100.71", 200, "Hanno Industrial — Precision Manufacturing",
         "Apache/2.4.49", ["Apache", "PHP"], False, "Marketing / Info", ext,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": False},
         _sec("Content-Security-Policy"), ["CVE-2021-41773"]),
        (f"intranet.{d}", "10.10.1.40", 200, "Hanno Intranet",
         "Microsoft-IIS/7.5", ["IIS", "ASP.NET"], True, "Login Portal", onp,
         {"protocol": "TLSv1.0", "expired": False, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"), ["CVE-2015-0204"]),
        (f"erp.{d}", "10.10.1.50", 200, "Hanno ERP",
         "Apache Tomcat/9.0.30", ["Tomcat", "Spring", "Java"], True, "Login Portal", onp,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy", "X-Frame-Options"), ["CVE-2022-22965"]),
        (f"rdgw.{d}", "10.10.1.60", 403, "RD Web Access",
         "Microsoft-IIS/8.5", ["IIS", "RD Gateway"], True, "Login Portal", onp,
         {"protocol": "TLSv1.1", "expired": False, "self_signed": False},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"), ["CVE-2019-0708"]),
        (f"legacy-web.{d}", "10.10.3.10", 200, "Production Line Reports",
         "Apache/2.2.15", ["Apache", "PHP/5.3", "OpenSSL/1.0.1"], False, "Dashboard (Kibana/Grafana)", onp,
         {"protocol": "TLSv1.0", "expired": True, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"),
         ["CVE-2014-0160", "CVE-2016-2107"]),
        (f"jenkins.{d}", "10.10.3.20", 200, "Dashboard [Jenkins]",
         "Jetty(9.4.30)", ["Jenkins", "Java", "Log4j"], True, "Dashboard (Kibana/Grafana)", onp,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy", "X-Frame-Options"), ["CVE-2021-44228"]),
        (f"fileserver.{d}", "10.10.1.30", 0, "",
         "", ["Windows Server 2016", "SMB"], False, "File / Storage", onp,
         {"protocol": "", "expired": False, "self_signed": False}, _sec(), ["CVE-2020-0796"]),
        (f"hmi.{d}", "10.10.4.10", 200, "Line-3 HMI Console",
         "Boa/0.94", ["Boa httpd", "SCADA"], True, "Dashboard (Kibana/Grafana)", onp,
         {"protocol": "", "expired": False, "self_signed": False}, _sec(), []),
        (f"bastion.{d}", "198.51.100.72", 0, "",
         "", ["OpenSSH 7.2"], False, None, ext,
         {"protocol": "", "expired": False, "self_signed": False}, _sec(), ["CVE-2018-15473"]),
        (f"sql01.{d}", "10.10.1.70", 0, "",
         "", ["Microsoft SQL Server 2014"], False, None, onp,
         {"protocol": "", "expired": False, "self_signed": False}, _sec(), []),
        (f"nas.{d}", "10.10.4.20", 200, "Synology DiskStation",
         "nginx", ["Synology DSM", "nginx"], True, "Admin Panel", onp,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy"), []),
        (f"nvr.{d}", "10.10.4.30", 200, "Camera NVR — Login",
         "", ["Hikvision NVR"], True, "Login Portal", onp,
         {"protocol": "", "expired": False, "self_signed": False}, _sec(), []),
        (f"grafana.{d}", "10.10.3.30", 200, "Grafana",
         "nginx", ["Grafana", "nginx"], True, "Dashboard (Kibana/Grafana)", onp,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy", "X-Frame-Options"), []),
        (f"vc.{d}", "10.10.1.80", 200, "vSphere Web Client",
         "", ["VMware vCenter", "Java"], True, "Admin Panel", onp,
         {"protocol": "TLSv1.2", "expired": False, "self_signed": True},
         _sec("Content-Security-Policy"), []),
        (f"mail-relay.{d}", "198.51.100.73", 0, "",
         "", ["Postfix", "OpenSSL/1.0.1e"], False, None, ext,
         {"protocol": "TLSv1.0", "expired": False, "self_signed": False}, _sec(), ["CVE-2015-0204"]),
        (f"old-citrix.{d}", "10.10.1.90", 200, "Citrix StoreFront",
         "Microsoft-IIS/7.5", ["IIS", "Citrix StoreFront"], True, "Login Portal", onp,
         {"protocol": "TLSv1.1", "expired": True, "self_signed": True},
         _sec("HSTS", "Content-Security-Policy", "X-Frame-Options"), ["CVE-2019-19781"]),
    ]
    # The public marketing site is fronted by a CDN (content delivery only — no WAF, so the
    # origin stays reachable and scores are unchanged). The rest of the estate is internal on-prem.
    cdn_front = {f"www.{d}": "cloudflare"}
    for (v, ip, st, title, srv, tech, login, otype, base, tls, sec, cves) in fp_hosts:
        ports = sorted({443 if st else 445} | ({80} if srv and st else set()))
        data = {**op(ip, base), "scheme": "https" if st else "", "http_status": st, "title": title,
                "server": srv, "technologies": tech, "tls": tls, "security": sec,
                "shodan": _shodan(ip, "Hanno Industrial", ports,
                                  ["eol"] if cves else [], *cves)}
        if login:
            data["login_panel"] = True
        if otype:
            data["operator_type"] = otype
        if v in cdn_front:
            data["cdn"] = True
            data["cdn_name"] = cdn_front[v]
        nodes.append(_node(v, H, FP, data))

    # Eliminated: resolve / liveness (a large estate always has dead + non-web hosts) -----------
    for sub in ("test-hmi", "old-dc", "backup2012", "wsus-old", "sharepoint2010"):
        nodes.append(_node(f"{sub}.{d}", H, None, {}, elim_stage=Stage.RESOLVE,
                           elim_reason="no DNS resolution"))
    for sub, ip in (("ntp", "10.10.0.5"), ("syslog", "10.10.0.6"), ("printer-fax", "10.10.4.40")):
        nodes.append(_node(f"{sub}.{d}", H, None, {**op(ip)}, elim_stage=Stage.LIVENESS,
                           elim_reason="no HTTP/S response"))

    for n in nodes:
        f.nodes[n.value] = n
    return f


TREBIA_FINDINGS = [
    ("T1190", "Broken object-level authorization (IDOR) on patient records",
     "api.gisco-health.example exposes /v1/patients/{id} with no ownership check — any authenticated "
     "patient token can read any other patient's medical record (BOLA/IDOR). Direct PHI exposure.",
     "critical"),
    ("T1059", "Stored XSS in the patient messaging feature",
     "app.gisco-health.example renders patient-to-clinician message bodies without output encoding; a "
     "stored cross-site-script executes in the clinician session, enabling session/token theft.", "critical"),
    ("T1078", "JWT algorithm-confusion authentication bypass",
     "The API accepts a token re-signed RS256→HS256 using the public key as the HMAC secret, allowing "
     "forgery of arbitrary user (and clinician) identities.", "high"),
    ("T1592", "GraphQL introspection + verbose errors disclose the full schema",
     "api.gisco-health.example leaves GraphQL introspection enabled and returns framework stack traces, "
     "mapping the entire data model and internal paths for an attacker.", "medium"),
    ("T1552", "Staging build serves a readable .env with live-shaped secrets",
     "staging.gisco-health.example exposes /.env (DB DSN, JWT signing key, third-party API keys). Staging "
     "shares the JWT secret with production, so the leak is not contained to non-prod.", "high"),
]

def _trebia_surus_rows() -> list[tuple]:
    """Surus (overt offensive scan) findings for Trebia, one osint_findings row per host so the
    findings-bridge attributes each to the right asset. Mirrors the web-app vulns already narrated
    in TREBIA_FINDINGS / the engagement memory, so the standalone Surus report and the chat agree.
    data_json is the raw {check, data} step list a real Surus run streams; findings_store.collect()
    expands it into surus-nuclei / surus-path findings."""
    def _nuclei(findings: list[dict]) -> dict:
        return {"check": "nuclei", "data": {"findings": findings}}

    def _paths(paths: list[str]) -> dict:
        return {"check": "common_paths", "data": [{"path": p} for p in paths]}

    def _row(host: str, steps: list[dict]) -> tuple:
        return (TREBIA, "surus", "webapp", f"Surus webapp — {host}",
                json.dumps(steps), _ts())

    api = "api.gisco-health.example"
    app = "app.gisco-health.example"
    admin = "admin.gisco-health.example"
    staging = "staging.gisco-health.example"
    return [
        _row(api, [
            _nuclei([
                {"name": "BOLA/IDOR on /v1/patients/{id} — cross-patient PHI read",
                 "template": "http/exposures/idor-patient-records", "severity": "critical",
                 "matched-at": f"https://{api}/v1/patients/1024"},
                {"name": "JWT algorithm-confusion (RS256→HS256) auth bypass",
                 "template": "http/misconfiguration/jwt-alg-confusion", "severity": "critical",
                 "matched-at": f"https://{api}/v1/auth/login"},
                {"name": "GraphQL introspection enabled + verbose stack traces",
                 "template": "http/exposures/graphql-introspection", "severity": "high",
                 "matched-at": f"https://{api}/graphql"},
            ]),
            _paths(["/v1/patients/{id}", "/v1/auth/login", "/graphql"]),
        ]),
        _row(app, [
            _nuclei([
                {"name": "Stored XSS in patient→clinician messaging",
                 "template": "http/vulnerabilities/xss/stored-xss", "severity": "critical",
                 "matched-at": f"https://{app}/messages"},
                {"name": "Content-Security-Policy header not enforced",
                 "template": "http/misconfiguration/missing-csp", "severity": "medium",
                 "matched-at": f"https://{app}/"},
            ]),
            _paths(["/login"]),
        ]),
        _row(admin, [
            _nuclei([
                {"name": "Stack trace discloses framework + server-side paths",
                 "template": "http/exposures/error-stack-trace", "severity": "medium",
                 "matched-at": f"https://{admin}/admin/login"},
            ]),
            _paths(["/admin/login"]),
        ]),
        _row(staging, [
            _nuclei([
                {"name": "Exposed /.env leaks live-shaped secrets (DB DSN, JWT key, API keys)",
                 "template": "http/exposures/configs/dotenv", "severity": "critical",
                 "matched-at": f"https://{staging}/.env"},
                {"name": "Debug endpoint /api/debug reachable on staging",
                 "template": "http/exposures/debug-endpoint", "severity": "high",
                 "matched-at": f"https://{staging}/api/debug"},
            ]),
            _paths(["/.env", "/api/debug"]),
        ]),
    ]


# ── Surus / autonomous-engine demo data ─────────────────────────────────────────
# Surus is Hannibal's L3 AI-driven offensive engine. A real run tags every command it runs
# with agent_name='surus' (so the Surus report's Commands-Run section, which matches
# agent_name LIKE 'surus%', captures it) and records the pass under autopilot_runs with
# receipts-grounded findings. We seed a completed run for the two offensive engagements so
# the demo shows the autonomous surface with no live LLM pass required. All targets are
# .example / documentation ranges.

def _cmd_host(cmd: str, default: str) -> str:
    """The host a demo command's URL names, else `default`. Each row's target must be the host
    the command actually hit, or the CP files it under the wrong asset's Scan Output."""
    m = re.search(r"https?://([^/'\"\s:]+)", cmd)
    return m.group(1) if m else default


def _surus_audit_rows(eid: str, host: str, cmds: list[tuple]) -> list[tuple]:
    """agent_name='surus' executed audit rows → the Surus report's Commands-Run section, in
    run order (source_ip is the egress the funnel already reports for the demo). `host` is
    only the fallback for a command that names no URL."""
    return [(eid, "executed", "surus", cmd, _cmd_host(cmd, host), out, ec, "81.27.86.137", _ts(i))
            for i, (cmd, out, ec) in enumerate(cmds)]


TREBIA_SURUS_CMDS = [
    ("httpx-toolkit -u https://app.gisco-health.example -sc -title -td -json",
     "200 · Gisco Health — Patient Portal · Next.js, React", 0),
    ("nuclei -u https://api.gisco-health.example -tags graphql,jwt,exposure -severity medium,high,critical",
     "[graphql-introspection] [medium] · [jwt-alg-confusion] [critical]", 0),
    ("curl -s https://api.gisco-health.example/graphql -d '{\"query\":\"{__schema{types{name}}}\"}'",
     "__schema returned: Patient, Prescription, User (introspection enabled)", 0),
    ("curl -s https://api.gisco-health.example/v1/patients/1024 -H 'Authorization: Bearer <patient-A token>'",
     "200 — returned patient 1024's record while authenticated as a different patient (BOLA/IDOR)", 0),
    ("ffuf -u https://staging.gisco-health.example/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200",
     ".env [200] · api/debug [200]", 0),
    ("curl -s https://staging.gisco-health.example/.env",
     "DATABASE_URL, JWT_SECRET, STRIPE_KEY present (live-shaped secrets)", 0),
]

CANNAE_SURUS_CMDS = [
    ("httpx-toolkit -u https://jenkins.barca-logistics.example -sc -title -td",
     "403 · Dashboard [Jenkins] · Jenkins, Java, Jetty", 0),
    ("nuclei -u https://jenkins.barca-logistics.example -tags exposure,default-login",
     "[jenkins-script-console] [high] · [jenkins-default-login] [high]", 0),
    ("curl -sk https://jenkins.barca-logistics.example/script",
     "Groovy script console reachable (Jenkins RCE surface)", 0),
    ("nuclei -u https://vpn.barca-logistics.example -tags cve,fortinet",
     "[fortios-path-traversal CVE-2018-13379] [critical]", 0),
    ("curl -sk 'https://vpn.barca-logistics.example/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession'",
     "session file disclosed — VPN credentials readable (CVE-2018-13379)", 0),
    ("curl -sk http://legacy-erp.barca-logistics.example/phpinfo.php",
     "phpinfo() page returned (PHP 5.3.29, full environment disclosure)", 0),
]


def _cannae_surus_rows() -> list[tuple]:
    """Surus (overt offensive pass) findings for Cannae — one osint_findings row per host,
    source='surus', so the findings-bridge attributes each to the right asset and the Surus
    report / has-run gating light up for the flagship pentest. Mirrors the CANNAE_FINDINGS
    web-facing criticals so the standalone Surus report and the chat agree."""
    def _nuclei(findings: list[dict]) -> dict:
        return {"check": "nuclei", "data": {"findings": findings}}

    def _paths(paths: list[str]) -> dict:
        return {"check": "common_paths", "data": [{"path": p} for p in paths]}

    def _row(host: str, steps: list[dict]) -> tuple:
        return (CANNAE, "surus", "network", f"Surus network — {host}",
                json.dumps(steps), _ts())

    jenkins = "jenkins.barca-logistics.example"
    vpn = "vpn.barca-logistics.example"
    erp = "legacy-erp.barca-logistics.example"
    return [
        _row(jenkins, [
            _nuclei([
                {"name": "Jenkins script console exposed (Groovy RCE surface)",
                 "template": "http/exposures/jenkins-script-console", "severity": "high",
                 "matched-at": f"https://{jenkins}/script"},
                {"name": "Jenkins weak/default authentication",
                 "template": "http/default-logins/jenkins-default-login", "severity": "high",
                 "matched-at": f"https://{jenkins}/"},
            ]),
            _paths(["/script", "/api/json"]),
        ]),
        _row(vpn, [
            _nuclei([
                {"name": "FortiOS SSL-VPN path traversal (CVE-2018-13379)",
                 "template": "http/cves/2018/CVE-2018-13379", "severity": "critical",
                 "matched-at": f"https://{vpn}/remote/fgt_lang"},
            ]),
        ]),
        _row(erp, [
            _nuclei([
                {"name": "phpinfo() disclosure", "template": "http/exposures/phpinfo",
                 "severity": "low", "matched-at": f"http://{erp}/phpinfo.php"},
            ]),
            _paths(["/phpinfo.php", "/.git/HEAD"]),
        ]),
    ]


def _surus_run_rows() -> list[tuple]:
    """autopilot_runs rows (completed) — power the Surus tab run history + the standalone
    Autonomous Pentest Report (/api/autopilot/report/{run_id})."""
    return [
        ("demo-run-trebia-01", TREBIA, "app.gisco-health.example", "web_app",
         "complete", 40, 1800.0, _ts(0), _ts(24)),
        ("demo-run-cannae-01", CANNAE, "jenkins.barca-logistics.example", "pentest",
         "complete", 40, 1800.0, _ts(0), _ts(19)),
    ]


def _autopilot_finding_rows(run_id: str, eid: str, items: list[tuple]) -> list[tuple]:
    """source='autopilot' findings for one run — each carries the command that proved it
    (provenance) and a verbatim evidence quote, mirroring the cite-or-omit invariant. Left
    unpromoted so they power the Autonomous Pentest Report without duplicating the curated
    reports' Findings section."""
    return [(eid, title, desc, sev, tgt, ev, cmd, "autopilot", run_id, 0, _ts(i))
            for i, (sev, title, tgt, ev, cmd, desc) in enumerate(items)]


TREBIA_RUN_FINDINGS = [
    ("critical", "BOLA/IDOR exposes cross-patient PHI", "api.gisco-health.example",
     "200 — returned patient 1024's record while authenticated as a different patient (BOLA/IDOR)",
     "curl -s https://api.gisco-health.example/v1/patients/1024 -H 'Authorization: Bearer <patient-A token>'",
     "The patient-records endpoint authorizes by session but not by object owner, so any "
     "authenticated patient can read another patient's PHI by iterating the id."),
    ("critical", "JWT algorithm-confusion auth bypass", "api.gisco-health.example",
     "[jwt-alg-confusion] [critical]",
     "nuclei -u https://api.gisco-health.example -tags graphql,jwt,exposure -severity medium,high,critical",
     "The API verifies RS256 tokens with a key it will also accept for HS256, letting an "
     "attacker forge a valid admin token from the published public key."),
    ("high", "GraphQL introspection + verbose errors", "api.gisco-health.example",
     "__schema returned: Patient, Prescription, User (introspection enabled)",
     "curl -s https://api.gisco-health.example/graphql -d '{\"query\":\"{__schema{types{name}}}\"}'",
     "Introspection is enabled in production, disclosing the full schema and easing further attacks."),
    ("critical", "Exposed .env leaks live-shaped secrets", "staging.gisco-health.example",
     "DATABASE_URL, JWT_SECRET, STRIPE_KEY present (live-shaped secrets)",
     "curl -s https://staging.gisco-health.example/.env",
     "The staging host serves its .env, exposing the database DSN, the JWT signing key and "
     "third-party API keys."),
]

CANNAE_RUN_FINDINGS = [
    ("high", "Jenkins script console reachable", "jenkins.barca-logistics.example",
     "Groovy script console reachable (Jenkins RCE surface)",
     "curl -sk https://jenkins.barca-logistics.example/script",
     "The Jenkins Groovy /script console is reachable — a direct remote-code-execution surface "
     "on the build server."),
    ("critical", "FortiOS SSL-VPN path traversal (CVE-2018-13379)", "vpn.barca-logistics.example",
     "session file disclosed — VPN credentials readable (CVE-2018-13379)",
     "curl -sk 'https://vpn.barca-logistics.example/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession'",
     "The FortiGate SSL-VPN discloses session files pre-auth, leaking plaintext VPN credentials."),
    ("low", "phpinfo() disclosure on legacy ERP", "legacy-erp.barca-logistics.example",
     "phpinfo() page returned (PHP 5.3.29, full environment disclosure)",
     "curl -sk http://legacy-erp.barca-logistics.example/phpinfo.php",
     "phpinfo() is exposed, disclosing the PHP version, loaded modules and server environment."),
]


TRASIMENE_FINDINGS = [
    ("T1190", "Domain controller missing MS-critical patches (Zerologon + EternalBlue)",
     "dc01.hanno-industrial.example (Windows Server 2012 R2) is fingerprinted vulnerable to Zerologon "
     "(CVE-2020-1472) and MS17-010/EternalBlue (CVE-2017-0144), with SMBv1 still enabled. Identified via "
     "version + protocol detection — NOT exploited. CVSS 10.0 · immediate-patch SLA.", "critical"),
    ("T1190", "Internet-facing Citrix ADC vulnerable to CVE-2019-19781",
     "vpn.hanno-industrial.example (Citrix ADC/NetScaler) matches the CVE-2019-19781 path-traversal RCE "
     "signature. Externally reachable. Detection only. CVSS 9.8 · KEV-listed · patch within 48h.", "critical"),
    ("T1190", "Confluence OGNL injection (CVE-2022-26134) on the internal wiki",
     "wiki.hanno-industrial.example runs Confluence 7.13.0, in range for the CVE-2022-26134 unauthenticated "
     "OGNL RCE. Identified by version banner. CVSS 9.8 · KEV-listed.", "critical"),
    ("T1190", "Exchange 2013 exposed to ProxyShell (CVE-2021-34473)",
     "exchange.hanno-industrial.example (Exchange 2013, IIS 8.5) is unpatched for the ProxyShell chain. "
     "End-of-life product — vendor support ended. CVSS 9.8 · recommend migration.", "high"),
    ("T1190", "PaperCut MF unauthenticated auth-bypass (CVE-2023-27350)",
     "print.hanno-industrial.example runs PaperCut MF 22.0.4, matching CVE-2023-27350. Also PrintNightmare "
     "(CVE-2021-34527) exposure on the print path. CVSS 9.8 · KEV-listed.", "high"),
    ("T1190", "Log4Shell-vulnerable Jenkins on the build network",
     "jenkins.hanno-industrial.example bundles a Log4j build in range for CVE-2021-44228 (Log4Shell). "
     "CVSS 10.0 · KEV-listed · upgrade Log4j / apply mitigation.", "critical"),
    ("T1190", "End-of-life web stack — Apache 2.4.49 (CVE-2021-41773) and PHP 5.3 / Heartbleed",
     "www (Apache 2.4.49, CVE-2021-41773 path traversal) and legacy-web (PHP 5.3, OpenSSL Heartbleed "
     "CVE-2014-0160, expired TLS 1.0) are past end-of-life. CVSS 7.5 / 7.5 · decommission or upgrade.", "high"),
    ("T1210", "SMBv1 and legacy TLS (1.0/1.1) broadly enabled across the estate",
     "SMBv1 (dc01, fileserver — SMBGhost CVE-2020-0796), TLS 1.0/1.1 and weak ciphers (FREAK CVE-2015-0204) "
     "appear on multiple hosts. Systemic hardening gap. CVSS 5.9–10.0 · disable legacy protocols.", "medium"),
]


def _trebia_events() -> list[dict]:
    d = "gisco-health.example"
    subs = ["www", "app", "api", "admin", "book", "docs", "status", "assets", "staging",
            "legacy-portal", "mx", "promo"]
    with_ip = [("www", "198.51.100.55"), ("app", "198.51.100.60"), ("api", "203.0.113.60"),
               ("admin", "203.0.113.61"), ("staging", "203.0.113.62"), ("book", "198.51.100.56")]
    return [
        _ev("cert_transparency", subdomains=[f"{s}.{d}" for s in subs], wildcards=[f"*.{d}"], certs=52),
        _ev("subfinder", subdomains=[{"host": f"{s}.{d}", "ip": ip} for s, ip in with_ip]),
        _ev("dns", records={"A": ["198.51.100.55"], "MX": ["aspmx.l.google.com"],
                            "NS": ["ns-cloud-b1.example", "ns-cloud-b2.example"],
                            "TXT": ["v=spf1 include:_spf.google.com -all"]}),
        _ev("whois", parsed={"registrar": "Fictional Registrar LLC (DEMO)", "created": "2019-11-08",
                             "expires": "2027-11-08", "registrant_org": "Gisco Health",
                             "name_servers": ["ns-cloud-b1.example", "ns-cloud-b2.example"],
                             "privacy": True, "country": "US"}),
        _ev("theharvester",
            hosts=[{"host": f"{s}.{d}", "ip": ip} for s, ip in with_ip[:4]],
            emails=[f"support@{d}", f"security@{d}", f"dev@{d}"]),
        _ev("people", email_format="{first}.{last}@" + d, people=[
            {"name": "Elena Barca", "title": "CTO", "source": "LinkedIn (OSINT)", "emails": [f"e.barca@{d}"]},
            {"name": "Tomas Vela", "title": "Lead Application Engineer", "source": "GitHub",
             "emails": [f"t.vela@{d}"]}]),
        _ev("mail_auth", domain=d, spf="v=spf1 include:_spf.google.com -all",
            dmarc_policy="quarantine", dkim=["google"],
            issues=["DMARC p=quarantine (not reject)"]),
        _ev("tls", san_hosts=[f"app.{d}", f"api.{d}", f"admin.{d}", f"*.{d}"]),
        _ev("http_probe", best={"url": f"https://app.{d}", "status": 200,
            "title": "Gisco Health — Patient Portal", "technologies": ["Next.js", "React"]}),
        _ev("http_probe", best={"url": f"https://api.{d}", "status": 401, "title": "",
            "technologies": ["GraphQL", "Express"]}),
        _ev("common_paths", found=[{"path": "/graphql", "status": 200},
            {"path": "/swagger.json", "status": 200}, {"path": "/.env", "status": 200},
            {"path": "/_next/static", "status": 200}]),
        _ev("nuclei", findings=[
            {"name": "BOLA/IDOR on /v1/patients/{id}", "severity": "critical", "matched-at": f"https://api.{d}"},
            {"name": "Stored XSS in patient message body", "severity": "critical", "matched-at": f"https://app.{d}"},
            {"name": "JWT RS256→HS256 algorithm confusion", "severity": "high", "matched-at": f"https://api.{d}"},
            {"name": "GraphQL introspection enabled", "severity": "medium", "matched-at": f"https://api.{d}"},
            {"name": "Exposed .env on staging", "severity": "high", "matched-at": f"https://staging.{d}"}]),
        _ev("wayback", urls=[{"url": f"https://app.{d}/v1"}],
            sensitive=[{"url": f"https://legacy-portal.{d}/config.inc.php.bak", "reason": "backup config"}]),
    ]


def _trasimene_events() -> list[dict]:
    d = "hanno-industrial.example"
    subs = ["www", "intranet", "erp", "vpn", "wiki", "print", "exchange", "dc01", "jenkins",
            "legacy-web", "rdgw", "fileserver", "hmi", "grafana", "nas", "nvr", "vc", "sql01"]
    with_ip = [("www", "198.51.100.71"), ("vpn", "198.51.100.70"), ("exchange", "10.10.1.20"),
               ("wiki", "10.10.2.10"), ("erp", "10.10.1.50"), ("dc01", "10.10.1.10")]
    return [
        _ev("cert_transparency", subdomains=[f"{s}.{d}" for s in subs], wildcards=[], certs=29),
        _ev("subfinder", subdomains=[{"host": f"{s}.{d}", "ip": ip} for s, ip in with_ip]),
        _ev("dns", records={"A": ["198.51.100.71"], "MX": [f"exchange.{d}"],
                            "NS": [f"dc01.{d}"],
                            "TXT": ["v=spf1 ip4:198.51.100.71 ~all"]}),
        _ev("whois", parsed={"registrar": "Fictional Registrar LLC (DEMO)", "created": "2004-05-19",
                             "expires": "2026-05-19", "registrant_org": "Hanno Industrial",
                             "name_servers": [f"dc01.{d}"], "country": "US"}),
        _ev("mail_auth", domain=d, spf="v=spf1 ip4:198.51.100.71 ~all", dmarc_policy="none", dkim=[],
            issues=["SPF ~all (softfail)", "No DMARC enforcement", "No DKIM"]),
        _ev("tls", san_hosts=[f"www.{d}", f"vpn.{d}", f"exchange.{d}"]),
        _ev("port_scan", open_ports=[
            {"port": 445, "banner": "Windows SMB (SMBv1 enabled)"},
            {"port": 3389, "banner": "MS RDP (Windows Server 2012 R2)"},
            {"port": 443, "banner": "Citrix NetScaler"}, {"port": 8090, "banner": "Confluence 7.13.0"},
            {"port": 9191, "banner": "PaperCut MF 22.0.4"}, {"port": 25, "banner": "Microsoft ESMTP (Exchange 2013)"},
            {"port": 1433, "banner": "Microsoft SQL Server 2014"}]),
        _ev("http_probe", best={"url": f"https://vpn.{d}", "status": 200, "title": "Citrix Gateway",
            "technologies": ["Citrix ADC"]}),
        _ev("nuclei", findings=[
            {"name": "Citrix ADC path traversal (CVE-2019-19781)", "severity": "critical", "matched-at": f"https://vpn.{d}"},
            {"name": "Confluence OGNL injection (CVE-2022-26134) — detection", "severity": "critical", "matched-at": f"https://wiki.{d}"},
            {"name": "Apache 2.4.49 path traversal (CVE-2021-41773) — detection", "severity": "high", "matched-at": f"https://www.{d}"},
            {"name": "SMBv1 enabled / MS17-010 signature", "severity": "high", "matched-at": f"tcp://dc01.{d}:445"},
            {"name": "Expired TLS 1.0 certificate", "severity": "low", "matched-at": f"https://legacy-web.{d}"}]),
        _ev("cve_correlate", products=[
            {"product": "Microsoft Windows Server", "version": "2012 R2", "cves": [
                _cc("CVE-2020-1472", 10.0, "critical", True, "Zerologon — Netlogon privilege escalation"),
                _cc("CVE-2017-0144", 8.1, "high", True, "EternalBlue — SMBv1 remote code execution")]},
            {"product": "Citrix ADC (NetScaler)", "version": "13.0", "cves": [
                _cc("CVE-2019-19781", 9.8, "critical", True, "Directory traversal → remote code execution")]},
            {"product": "Atlassian Confluence", "version": "7.13.0", "cves": [
                _cc("CVE-2022-26134", 9.8, "critical", True, "Unauthenticated OGNL injection RCE")]},
            {"product": "Microsoft Exchange Server", "version": "2013", "cves": [
                _cc("CVE-2021-34473", 9.8, "critical", True, "ProxyShell pre-auth RCE chain")]},
            {"product": "PaperCut MF", "version": "22.0.4", "cves": [
                _cc("CVE-2023-27350", 9.8, "critical", True, "Unauthenticated authentication bypass")]},
            {"product": "Apache HTTP Server", "version": "2.4.49", "cves": [
                _cc("CVE-2021-41773", 7.5, "high", True, "Path traversal / RCE")]},
            {"product": "Apache Log4j", "version": "2.14.1", "cves": [
                _cc("CVE-2021-44228", 10.0, "critical", True, "Log4Shell JNDI RCE")]},
            {"product": "OpenSSL", "version": "1.0.1", "cves": [
                _cc("CVE-2014-0160", 7.5, "high", False, "Heartbleed memory disclosure"),
                _cc("CVE-2015-0204", 3.7, "low", False, "FREAK export-cipher downgrade")]}]),
        _ev("shodan", configured=True, ip="198.51.100.70", org="Hanno Industrial", ports=[443],
            hostnames=[f"vpn.{d}"], vulns=["CVE-2019-19781"], tags=["citrix", "netscaler"]),
    ]


TREBIA_NEXT_STEPS = [
    "Confirm the IDOR on /v1/patients/{id} with two low-privilege test accounts (read-only, approved).",
    "Reproduce the stored XSS end-to-end and demonstrate clinician-session token theft in a sandbox.",
    "Validate the JWT alg-confusion forgery against a non-production tenant only.",
    "Rotate every secret exposed in the staging /.env and split the staging/production JWT keys.",
]
TRASIMENE_NEXT_STEPS = [
    "Prioritize the KEV-listed criticals (Zerologon, Citrix CVE-2019-19781, Confluence, ProxyShell, PaperCut, Log4Shell) for immediate patching.",
    "Disable SMBv1 and TLS 1.0/1.1 estate-wide; enforce SMB signing.",
    "Decommission or isolate end-of-life systems (Exchange 2013, PHP 5.3, Apache 2.2/2.4.49, Windows Server 2012 R2).",
    "Re-scan to validate remediation against the PCI DSS 4.0.1 / ISO 27001:2022 control set and close the CVSS-ranked SLAs.",
]


TREBIA_MEMORY = """# Engagement Memory — Trebia (Gisco Health)

**FICTIONAL DEMO ENGAGEMENT — no real data.**

## Client
Gisco Health — a healthcare SaaS running a patient-portal web application (React/Next.js SPA
with a Node/GraphQL API). Cloud-hosted; production fronted by Cloudflare, origins on AWS.
Engagement type: **web application penetration test** (OWASP WSTG 4.2 / Top 10 / ASVS).
Current phase: exploitation.

## Scope
- Domain: gisco-health.example (the app + api + admin + staging)
- In scope: app.*, api.*, admin.*, staging.* and their endpoints
- Out of scope: the marketing site, third-party embeds, and any real patient data
- Per-role test accounts provisioned (patient, clinician); business-logic testing authorized.

## Key findings so far
- **Critical:** BOLA/IDOR on /v1/patients/{id} — cross-patient PHI read
- **Critical:** stored XSS in patient→clinician messaging
- **High:** JWT RS256→HS256 algorithm-confusion auth bypass
- **High:** staging /.env leaks live-shaped secrets (shared JWT key with prod)
- **Medium:** GraphQL introspection + verbose errors disclose the schema

## Notes
Narrow scope, deep on one app — the funnel hand-picks app/api/admin/staging for the loud
stages and the value is endpoint-level (IDOR, XSS, JWT, GraphQL), not host breadth.
"""

TRASIMENE_MEMORY = """# Engagement Memory — Trasimene (Hanno Industrial)

**FICTIONAL DEMO ENGAGEMENT — no real data.**

## Client
Hanno Industrial — a manufacturing company with a large, flat, aging IT/OT estate (its own
AS64510, internal 10.10.0.0/16 plus a few internet-facing hosts). Engagement type:
**vulnerability assessment** (NIST SP 800-115 / CVSS v4.0) — NON-exploitative, Tier 1.
Compliance driver: PCI DSS 4.0.1 / ISO 27001:2022. Current phase: report.

## Scope
- Domain: hanno-industrial.example (+ internal estate)
- Ranges: 10.10.0.0/16 (internal), 198.51.100.0/24 (documentation, internet-facing)
- Rules of engagement: **identify and grade, do not exploit.** Version-detection + CVE
  correlation only; no proof-of-concept exploitation, no credential attacks.

## Key findings so far (CVSS-graded, detection only)
- **Critical:** dc01 — Zerologon (CVE-2020-1472) + EternalBlue (CVE-2017-0144), SMBv1 on
- **Critical:** vpn — internet-facing Citrix ADC (CVE-2019-19781, KEV)
- **Critical:** wiki — Confluence OGNL RCE (CVE-2022-26134, KEV)
- **Critical:** jenkins — Log4Shell (CVE-2021-44228, KEV)
- **High:** exchange (ProxyShell, EOL), print (PaperCut CVE-2023-27350), EOL web stack
- **Medium (systemic):** SMBv1 + TLS 1.0/1.1 + weak ciphers estate-wide

## Notes
Breadth over depth. Every alive host is fingerprinted and CVE-correlated so the CVSS grader
can rank the whole inventory with remediation SLAs. Nodes stop at Ports (nmap -sV -O) — the
exploit stage is disabled for this engagement type (ADR-0006 Tier-1 ceiling).
"""


# ── Methodology gate: an approved plan per engagement (the AI-gen→edit→review→approve surface) ─

def _methodology_row(eid: str, content: str) -> tuple:
    review = json.dumps({"approved": True, "issues": []})
    return (eid, content.strip() + "\n", "approved", review, "", _ts(0), _ts(2), _ts(2))


CANNAE_METHODOLOGY = """# Methodology — Cannae (Barca Logistics)

**Type:** External Network Penetration Test · **Framework:** PTES / NIST SP 800-115

## Rules of engagement
- Authorized, time-boxed external test of barca-logistics.example and 192.0.2.0/24.
- Permitted hours: business-hours OK (non-production impact expected to be low).
- Signed authorization / SoW on file; deconfliction contact designated.
- Evidence handled per client data-handling agreement; no exfiltration of real records.

## Approach
1. Passive recon — subdomains, cert transparency, WHOIS/RDAP, breach-cred exposure.
2. Active funnel — resolve → liveness → visual → fingerprint, then hand-pick high-value hosts.
3. Loud stages (opt-in) — nmap -sV -O, then nuclei on the selected cohort.
4. Validate exposed services (Jenkins, OWA/ProxyLogon, FortiGate SSL-VPN) with least-impact PoC.
5. Password-spray recovered breach creds only with explicit approval and rate limiting.

## Exclusions
- No denial-of-service, no destructive testing, no lateral movement without written approval.
"""

ZAMA_METHODOLOGY = """# Methodology — Zama (Metellus Financial)

**Type:** Red Team (external) · **Framework:** MITRE ATT&CK / TIBER-EU / CBEST

## Rules of engagement
- Emulated actor: financially-motivated external threat. Objective (crown jewels): reach the
  payments/admin plane and customer PII without tripping the WAF/SOC.
- Assumed-breach not used — this is a black-box external kill-chain.
- OPSEC: stealth profile 'sneaky', paced requests, rotating egress; C2 infra pre-registered.
- Legal authorization + deconfliction with the blue team lead on file.

## Approach (ATT&CK-mapped)
1. Reconnaissance (TA0043) — passive surface, WAF/CDN mapping, non-prod origin discovery.
2. Resource Development / Initial Access (TA0001) — target the non-prod estate outside the WAF.
3. Focus: grafana-uat (anonymous + plugin traversal), admin (JWT alg=none), public S3 bucket.
4. Exfil path validation on the KYC data archive (read-only, sandboxed).

## Exclusions
- Production customer-facing transactions untouched; no real fund movement; no data destruction.
"""

TREBIA_METHODOLOGY = """# Methodology — Trebia (Gisco Health)

**Type:** Web Application Penetration Test · **Framework:** OWASP WSTG 4.2 / Top 10 / ASVS

## Rules of engagement
- Scope limited to the Gisco patient-portal app, its API, admin, and staging.
- Per-role test accounts provisioned (patient, clinician). Business-logic testing authorized.
- No testing against real patient PHI; use seeded test records only.
- WAF/CDN present on production — coordinate to avoid blocking legitimate users.

## Approach (WSTG-mapped)
1. Configuration & deployment — TLS, headers, staging exposure, /.env, source maps.
2. Identity & session — JWT handling (alg confusion), session fixation, password reset.
3. Authorization — BOLA/IDOR across /v1/patients/{id}, role boundaries (patient vs clinician).
4. Input handling — reflected/stored XSS, SQLi, GraphQL introspection & abuse.
5. Business logic — appointment/booking flows, billing endpoints.

## Exclusions
- No destructive writes to shared records; no automated scanning that floods the API.
"""

TRASIMENE_METHODOLOGY = """# Methodology — Trasimene (Hanno Industrial)

**Type:** Vulnerability Assessment (NON-exploitative) · **Framework:** NIST SP 800-115 / CVSS v4.0

## Rules of engagement
- **Identify and grade, do NOT exploit.** No proof-of-concept exploitation, no credential attacks,
  no DoS. Version-detection + CVE correlation only (Tier-1 ceiling, ADR-0006).
- Asset criticality supplied by client; OT/SCADA hosts (hmi, nvr) scanned read-only, low-rate.
- Compliance driver: PCI DSS 4.0.1 / ISO 27001:2022 / NIST CSF 2.0.

## Approach
1. Discovery — full estate inventory (internal 10.10.0.0/16 + internet-facing).
2. Fingerprint — service/version detection (nmap -sV -O), banner + protocol analysis.
3. Correlate — map versions to CVEs; grade with CVSS v4.0; flag KEV-listed items.
4. Validate — eliminate false positives by version/config review (no exploitation).
5. Report — remediation SLAs ranked by CVSS + KEV + asset criticality.

## Exclusions
- No exploitation, no lateral movement, no password attacks, no service disruption.
"""


def _seed_cannae(conn) -> None:
    """Seed ONLY the Cannae demo engagement into an already-open connection — the single
    populated (entirely fictional) engagement a fresh install ships with. Idempotent: wipes any
    prior Cannae rows/files first. Reuses the same builders as the full four-engagement seed."""
    scope = {
        "cidrs": ["192.0.2.0/24"], "ips": [], "domains": ["barca-logistics.example"],
        "time_window": None, "engagement_type": "pentest", "current_phase": "exploiting",
        "engagement_brief": "Fictional demo: external pentest of Barca Logistics, a mid-size "
                            "shipping company with a traditional on-prem web estate.",
        "tools": ["nmap", "httpx", "subfinder", "nuclei", "gowitness", "whois", "theHarvester"]}

    # Wipe the current id AND legacy ids (symmetric with seed()), so a first-run demo can
    # never leave an orphaned demo-* Cannae row from a DB seeded under the old scheme.
    for eid in (CANNAE, *_LEGACY_DEMO_IDS):
        for tbl in ("active_funnel_nodes", "active_funnel_state", "osint_findings", "osint_runs",
                    "findings", "audit_log", "report_overrides", "engagement_methodology",
                    "intel_chunks", "autopilot_runs", "pending_commands"):
            conn.execute(f"DELETE FROM {tbl} WHERE engagement_id=?", (eid,))
        conn.execute("DELETE FROM engagements WHERE id=?", (eid,))
        shutil.rmtree(Path("data/engagements") / eid, ignore_errors=True)
        shutil.rmtree(Path("data/screenshots") / eid, ignore_errors=True)

    conn.execute(
        "INSERT INTO engagements (id, name, description, scope_json, status, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (CANNAE, "Cannae", "Barca Logistics — external network penetration test (DEMO)",
         json.dumps(scope), "active", _ts(), _ts()))

    fn = build_cannae()
    _synth_scans(list(fn.nodes.values()))            # Select-box SCANS tiles + row tool tags
    try:
        _add_screenshots(CANNAE, fn)
    except Exception as exc:                         # Pillow missing / render error → skip shots
        print(f"(screenshots skipped for {CANNAE}: {exc})")
    save_funnel(fn, conn)

    conn.executemany(
        "INSERT INTO osint_findings (engagement_id, source, finding_type, title, data_json, created_at) "
        "VALUES (?,?,?,?,?,?)",
        _osint_rows(CANNAE, "barca-logistics.example", "Barca Logistics",
                    ["j.almeida@barca-logistics.example", "s.okonkwo@barca-logistics.example"])
        + _cannae_surus_rows())
    conn.executemany(
        "INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, "
        "next_steps_json, started_at, finished_at) VALUES (?,?,?,?,?,?,?,?)",
        [_osint_run_row(CANNAE, "barca-logistics.example", _cannae_events(), CANNAE_NEXT_STEPS)])
    conn.executemany(
        "INSERT INTO audit_log (engagement_id, event_type, agent_name, command, target, output, "
        "exit_code, source_ip, timestamp) VALUES (?,?,?,?,?,?,?,?,?)",
        _audit_rows(CANNAE, "barca-logistics.example")
        + _surus_audit_rows(CANNAE, "jenkins.barca-logistics.example", CANNAE_SURUS_CMDS))
    conn.executemany(
        "INSERT INTO findings (engagement_id, attack_technique_id, title, description, severity, created_at) "
        "VALUES (?,?,?,?,?,?)",
        _finding_rows(CANNAE, CANNAE_FINDINGS))
    conn.executemany(
        "INSERT INTO engagement_methodology (engagement_id, content, status, review_json, "
        "config_hash, created_at, updated_at, approved_at) VALUES (?,?,?,?,?,?,?,?)",
        [_methodology_row(CANNAE, CANNAE_METHODOLOGY)])
    findings_store.collect(CANNAE, conn=conn)
    conn.execute("UPDATE findings SET promoted=1 WHERE engagement_id=? "
                 "AND severity IN ('critical','high','medium')", (CANNAE,))
    # Autonomous engine: a completed Surus run (source='autopilot', unpromoted) so the
    # first-run demo also shows the Surus run history + Autonomous Pentest Report.
    conn.executemany(
        "INSERT INTO autopilot_runs (id, engagement_id, target, engagement_type, status, "
        "step_cap, time_cap_secs, started_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?)",
        [("demo-run-cannae-01", CANNAE, "jenkins.barca-logistics.example", "pentest",
          "complete", 40, 1800.0, _ts(0), _ts(19))])
    conn.executemany(
        "INSERT INTO findings (engagement_id, title, description, severity, target, evidence, "
        "command, source, run_id, promoted, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        _autopilot_finding_rows("demo-run-cannae-01", CANNAE, CANNAE_RUN_FINDINGS))
    _write_memory(CANNAE, CANNAE_MEMORY)


def ensure_first_run_demo() -> bool:
    """First-run bootstrap for a fresh install: if there are NO engagements yet, seed the single
    Cannae demo so the app opens with one populated (fictional) engagement instead of a blank
    slate — the guided tour then has real data to ride on. Returns True iff it seeded. Assumes
    init_db() already ran. Never touches a database that already has engagements; never raises."""
    from src.database import get_conn
    with get_conn() as conn:
        row = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()
        if row and row[0] > 0:
            return False
        _seed_cannae(conn)
    return True


def seed() -> None:
    cfg = get_config()
    init_db(cfg.database.path)

    engagements = [
        (CANNAE, "Cannae", "Barca Logistics — external network penetration test (DEMO)", {
            "cidrs": ["192.0.2.0/24"], "ips": [], "domains": ["barca-logistics.example"],
            "time_window": None, "engagement_type": "pentest", "current_phase": "exploiting",
            "engagement_brief": "Fictional demo: external pentest of Barca Logistics, a mid-size "
                                "shipping company with a traditional on-prem web estate.",
            "tools": ["nmap", "httpx", "subfinder", "nuclei", "gowitness", "whois", "theHarvester"]}),
        (ZAMA, "Zama", "Metellus Financial — cloud external assessment (DEMO)", {
            "cidrs": ["198.51.100.0/24", "203.0.113.0/24"], "ips": [],
            "domains": ["metellus-financial.example"], "time_window": None,
            "engagement_type": "red_team", "current_phase": "exploiting",
            "engagement_brief": "Fictional demo: red-team-style external assessment of Metellus "
                                "Financial, a cloud-native fintech fronted by Cloudflare + AWS.",
            "tools": ["nmap", "httpx", "subfinder", "nuclei", "gowitness", "whois", "theHarvester"]}),
        (TREBIA, "Trebia", "Gisco Health — web application penetration test (DEMO)", {
            "cidrs": [], "ips": [], "domains": ["gisco-health.example"], "time_window": None,
            "engagement_type": "web_app", "current_phase": "exploiting",
            "engagement_brief": "Fictional demo: web-app pentest of Gisco Health, a healthcare SaaS "
                                "patient portal (React/Next.js SPA + GraphQL API). OWASP WSTG 4.2.",
            "tools": ["httpx", "subfinder", "nuclei", "gowitness", "whois", "theHarvester"]}),
        (TRASIMENE, "Trasimene", "Hanno Industrial — vulnerability assessment (DEMO)", {
            "cidrs": ["10.10.0.0/16", "198.51.100.0/24"], "ips": [],
            "domains": ["hanno-industrial.example"], "time_window": None,
            "engagement_type": "vuln_assessment", "current_phase": "report",
            "engagement_brief": "Fictional demo: non-exploitative vulnerability assessment of Hanno "
                                "Industrial, a manufacturer with a large EOL-heavy estate. NIST SP 800-115.",
            "tools": ["nmap", "httpx", "subfinder", "nuclei", "whois"]}),
    ]

    with get_conn() as conn:
        # Idempotent wipe of any prior demo rows (current + legacy ids).
        for eid in DEMO_IDS + _LEGACY_DEMO_IDS:
            for tbl in ("active_funnel_nodes", "active_funnel_state", "osint_findings",
                        "osint_runs", "findings", "audit_log", "report_overrides",
                        "engagement_methodology", "intel_chunks", "autopilot_runs",
                        "pending_commands"):
                conn.execute(f"DELETE FROM {tbl} WHERE engagement_id=?", (eid,))
            conn.execute("DELETE FROM engagements WHERE id=?", (eid,))
            shutil.rmtree(Path("data/engagements") / eid, ignore_errors=True)
            shutil.rmtree(Path("data/screenshots") / eid, ignore_errors=True)

        for eid, name, desc, scope in engagements:
            conn.execute(
                "INSERT INTO engagements (id, name, description, scope_json, status, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (eid, name, desc, json.dumps(scope), "active", _ts(), _ts()))

        # Active funnels (real scorer computes each node's EASM priority) + placeholder shots.
        funnels = {CANNAE: build_cannae(), ZAMA: build_zama(),
                   TREBIA: build_trebia(), TRASIMENE: build_trasimene()}
        # Make the offensive engagements' Select-box SCANS tiles + per-row tool tags read as if
        # per-host scans had been run (Trasimene stays a non-exploitative vuln assessment).
        for _eid in (CANNAE, ZAMA, TREBIA):
            _synth_scans(list(funnels[_eid].nodes.values()))
        for eid, fn in funnels.items():
            try:
                _add_screenshots(eid, fn)
            except Exception as exc:                     # Pillow missing / render error → skip shots
                print(f"(screenshots skipped for {eid}: {exc})")
            save_funnel(fn, conn)

        # OSINT findings.
        conn.executemany(
            "INSERT INTO osint_findings (engagement_id, source, finding_type, title, data_json, created_at) "
            "VALUES (?,?,?,?,?,?)",
            _osint_rows(CANNAE, "barca-logistics.example", "Barca Logistics",
                        ["j.almeida@barca-logistics.example", "s.okonkwo@barca-logistics.example"])
            + _cannae_surus_rows()
            + _osint_rows(ZAMA, "metellus-financial.example", "Metellus Financial",
                          ["a.rossi@metellus-financial.example", "priya.nair@metellus-financial.example"])
            + _osint_rows(TREBIA, "gisco-health.example", "Gisco Health",
                          ["e.barca@gisco-health.example", "t.vela@gisco-health.example"])
            + _trebia_surus_rows()
            + _osint_rows(TRASIMENE, "hanno-industrial.example", "Hanno Industrial",
                          ["it@hanno-industrial.example", "admin@hanno-industrial.example"]))

        # OSINT run (findings_json events) — the source both the Executive and Full reports render.
        conn.executemany(
            "INSERT INTO osint_runs (engagement_id, target, mode, status, findings_json, "
            "next_steps_json, started_at, finished_at) VALUES (?,?,?,?,?,?,?,?)",
            [_osint_run_row(CANNAE, "barca-logistics.example", _cannae_events(), CANNAE_NEXT_STEPS),
             _osint_run_row(ZAMA, "metellus-financial.example", _zama_events(), ZAMA_NEXT_STEPS),
             _osint_run_row(TREBIA, "gisco-health.example", _trebia_events(), TREBIA_NEXT_STEPS),
             _osint_run_row(TRASIMENE, "hanno-industrial.example", _trasimene_events(), TRASIMENE_NEXT_STEPS)])

        # Audit log (Commands Run / Tools Used / Timeline).
        conn.executemany(
            "INSERT INTO audit_log (engagement_id, event_type, agent_name, command, target, output, "
            "exit_code, source_ip, timestamp) VALUES (?,?,?,?,?,?,?,?,?)",
            _audit_rows(CANNAE, "barca-logistics.example") + _audit_rows(ZAMA, "metellus-financial.example")
            + _audit_rows(TREBIA, "gisco-health.example") + _audit_rows(TRASIMENE, "hanno-industrial.example")
            + _surus_audit_rows(TREBIA, "app.gisco-health.example", TREBIA_SURUS_CMDS)
            + _surus_audit_rows(CANNAE, "jenkins.barca-logistics.example", CANNAE_SURUS_CMDS))

        # Curated findings.
        conn.executemany(
            "INSERT INTO findings (engagement_id, attack_technique_id, title, description, severity, created_at) "
            "VALUES (?,?,?,?,?,?)",
            _finding_rows(CANNAE, CANNAE_FINDINGS) + _finding_rows(ZAMA, ZAMA_FINDINGS)
            + _finding_rows(TREBIA, TREBIA_FINDINGS) + _finding_rows(TRASIMENE, TRASIMENE_FINDINGS))

        # Methodology gate — an approved plan per engagement (the AI-gen→edit→review→approve surface).
        conn.executemany(
            "INSERT INTO engagement_methodology (engagement_id, content, status, review_json, "
            "config_hash, created_at, updated_at, approved_at) VALUES (?,?,?,?,?,?,?,?)",
            [_methodology_row(CANNAE, CANNAE_METHODOLOGY), _methodology_row(ZAMA, ZAMA_METHODOLOGY),
             _methodology_row(TREBIA, TREBIA_METHODOLOGY), _methodology_row(TRASIMENE, TRASIMENE_METHODOLOGY)])

        # Findings-bridge (v1.11.0): derive findings from the seeded funnel + OSINT into the
        # unified store and PROMOTE the serious ones, so the demo's Executive + Full reports show
        # a populated Findings section out of the box (and the Report-tab triage panel is pre-filled).
        for eid in DEMO_IDS:
            findings_store.collect(eid, conn=conn)
            conn.execute(
                "UPDATE findings SET promoted=1 WHERE engagement_id=? "
                "AND severity IN ('critical','high','medium')", (eid,))

        # Autonomous engine (Surus / autopilot): a completed L3 run per offensive engagement
        # → the Surus tab run history + the standalone Autonomous Pentest Report. Inserted
        # AFTER the promote pass with source='autopilot' + promoted=0, so these receipts-
        # grounded findings power that report without doubling up the curated Findings section.
        conn.executemany(
            "INSERT INTO autopilot_runs (id, engagement_id, target, engagement_type, status, "
            "step_cap, time_cap_secs, started_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?)",
            _surus_run_rows())
        conn.executemany(
            "INSERT INTO findings (engagement_id, title, description, severity, target, evidence, "
            "command, source, run_id, promoted, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            _autopilot_finding_rows("demo-run-trebia-01", TREBIA, TREBIA_RUN_FINDINGS)
            + _autopilot_finding_rows("demo-run-cannae-01", CANNAE, CANNAE_RUN_FINDINGS))

    _write_memory(CANNAE, CANNAE_MEMORY)
    _write_memory(ZAMA, ZAMA_MEMORY)
    _write_memory(TREBIA, TREBIA_MEMORY)
    _write_memory(TRASIMENE, TRASIMENE_MEMORY)

    # Summary.
    with get_conn() as conn:
        for eid, name in ((CANNAE, "Cannae"), (ZAMA, "Zama"),
                          (TREBIA, "Trebia"), (TRASIMENE, "Trasimene")):
            nodes = conn.execute("SELECT COUNT(*) FROM active_funnel_nodes WHERE engagement_id=?", (eid,)).fetchone()[0]
            alive = conn.execute("SELECT COUNT(*) FROM active_funnel_nodes WHERE engagement_id=? AND eliminated_stage IS NULL", (eid,)).fetchone()[0]
            osint = conn.execute("SELECT COUNT(*) FROM osint_findings WHERE engagement_id=?", (eid,)).fetchone()[0]
            finds = conn.execute("SELECT COUNT(*) FROM findings WHERE engagement_id=?", (eid,)).fetchone()[0]
            promo = conn.execute("SELECT COUNT(*) FROM findings WHERE engagement_id=? AND promoted=1", (eid,)).fetchone()[0]
            print(f"{name:8} ({eid}): {nodes} nodes ({alive} alive), {osint} OSINT findings, "
                  f"{finds} findings ({promo} promoted to reports)")


if __name__ == "__main__":
    seed()
    print("Demo engagements seeded. Restart/refresh Hannibal to see "
          "Cannae, Zama, Trebia and Trasimene.")
