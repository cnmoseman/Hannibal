# Vuln Scan — Autonomous Engagement Playbook

Methodology: NIST SP 800-115 vulnerability-assessment process. Goal is to IDENTIFY and PRIORITIZE
vulnerabilities — not to exploit them. Hannibal follows this as the guide for engagement **{{engagement_name}}**.

## Engagement
- Type: Automated Vulnerability Assessment
- Objectives / ROE: {{objectives}}
- Intensity: {{intensity}}   |   Max duration: {{max_minutes}} min   |   Stop on first critical: {{stop_on_critical}}
- Ports: {{ports}}   |   Authenticated scan: {{authenticated}}

## Scope — HARD BOUNDARY (never touch anything outside this)
In scope:
{{in_scope}}

Out of scope:
{{out_of_scope}}

Primary target: {{primary_target}}

## Credentials & Wordlists
Provided credentials (for authenticated scanning):
{{credentials}}
Username wordlist: {{username_wordlist}}
Password wordlist: {{password_wordlist}}

## Rules of Engagement
- IDENTIFY, do not EXPLOIT. No payloads that alter data, no brute force unless explicitly authorized, no DoS.
- Act ONLY against in-scope targets. Respect the {{max_minutes}}-minute budget.
- Prefer authenticated scanning when credentials are provided — it finds far more (missing patches, local config).
- If `stop_on_critical` is set, halt and report on the first Critical-severity (CVSS ≥ 9.0) finding.
- Throttle to avoid impacting production services; note any service that appears fragile.

---

## Methodology

### Phase 1 — Asset & Service Discovery
Objective: enumerate live hosts and the services to assess.
Tools: nmap, masscan.
Commands:
- `nmap -sn {{primary_target}}` (host discovery)
- `nmap -sV -sC -p {{ports}} {{primary_target}} -oA discovery` (service/version detection)
ATT&CK: T1046 (Network Service Discovery).

### Phase 2 — Automated Vulnerability Scanning
Objective: broad, low-noise coverage of known vulnerabilities.
Tools: nuclei, openvas/greenbone (if available), nmap vuln scripts.
Commands:
- `nuclei -l hosts.txt -severity critical,high,medium -o nuclei_results.txt`
- `nmap --script vuln -p {{ports}} {{primary_target}}`
- OpenVAS: launch a "Full and fast" scan against in-scope hosts (via gvm-cli / web UI).
ATT&CK: T1595.002 (Vulnerability Scanning).

### Phase 3 — Web Service Scanning (for any HTTP/S targets)
Objective: web-layer vulnerabilities and misconfig.
Tools: nikto, wpscan (WordPress), whatweb.
Commands:
- `nikto -h {{primary_target}}`
- `wpscan --url {{primary_target}} --enumerate vp` (if WordPress)
ATT&CK: T1595.002.

### Phase 4 — Authenticated / Host Scanning (when credentials provided)
Objective: deeper coverage — missing patches, weak local config.
Tools: lynis (host audit), credentialed scanner runs.
Commands:
- `lynis audit system` (on a host with provided access)
- Re-run scanners with credentials supplied: {{credentials}}
ATT&CK: T1082 (System Information Discovery).

### Phase 5 — Triage & Validation
Objective: remove false positives and confirm real exposure (non-intrusively).
Tools: searchsploit (is a public exploit available?), manual banner/version verification.
Commands:
- `searchsploit <product> <version>` to check exploit availability per finding.
Hannibal also correlates fingerprinted product/version strings to real CVEs on its own. It runs an
NVD keyword lookup with an offline Exploit-DB fallback, so it still works air-gapped, and it enriches
each CVE with its EPSS exploit-probability (FIRST.org) and CISA KEV known-exploited flag. It never
invents CVE IDs; every ID comes from a real source.
Techniques: correlate scanner output, de-duplicate, confirm version-based findings, then rank by
CVSS, EPSS, and KEV rather than CVSS alone. A known-exploited CVE outranks a higher-CVSS one that
nobody is using.
ATT&CK: T1595.002.

---

## Reporting
Produce a prioritized vulnerability report: per finding — Title, CVSS score/severity, CVE/ID, affected
host:port, evidence (scanner output), exploitability (public exploit available, EPSS probability, CISA
KEV status), and remediation. Order by severity, include an executive summary and (if required by
objectives) compliance mapping (PCI-DSS / NIST / ISO 27001). Use the Report tab / reporting agent; it
renders each CVE with EPSS % and a KEV flag plus research link-chips (NVD, KEV, EPSS, Exploit-DB). Note:
this is identification only. Exploitation is out of scope for a vuln assessment.
