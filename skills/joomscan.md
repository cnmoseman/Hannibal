---
name: joomscan
description: Use this skill whenever a task involves assessing a Joomla website — fingerprinting the Joomla version, enumerating installed components/extensions, or checking for known Joomla component vulnerabilities, misconfigurations, exposed admin pages, and leaked config/backup files. Trigger on phrases like "scan this Joomla site", "enumerate Joomla components", "check Joomla for vulnerabilities", "is this Joomla vulnerable", "joomla version", or any mention of joomscan / OWASP JoomScan directly — even if unnamed, when the target is a Joomla CMS. For WordPress use wpscan; for Drupal/other or unknown CMS use cmseek.
---

# JoomScan (OWASP)

## What It Is

OWASP JoomScan is a Joomla-focused vulnerability scanner. It fingerprints the Joomla core version, enumerates installed components/extensions, and checks each against a database of known vulnerabilities, then flags misconfigurations, exposed admin interfaces, and leaked config/backup files. It fills the Joomla gap alongside Hannibal's existing wpscan (WordPress).

**Check installed:** `joomscan --version`
**No root required.** It makes HTTP(S) requests to the target — active web enumeration.

---

## How It Works

1. **Fingerprint** — requests known Joomla paths/markers to confirm Joomla and read its version.
2. **Component enumeration** — probes for installed components and their versions.
3. **Vulnerability match** — maps the core/component versions against its known-vuln database (CVE/exploit references).
4. **Exposure checks** — looks for readable config/backup files, directory listings, and exposed admin pages.
5. **Report** — prints a report to stdout and writes an HTML/text report under its `reports/` directory.

**Default behavior** (`joomscan --url <t>`): full fingerprint + component + vuln pass against the target.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess — `joomscan --url <target>`.
- **Privileges:** none.
- **Active CMS enumeration:** sends many requests; visible in logs. Keep behind engagement authorization (tier 2 — operator confirm).
- **Findings:** the Joomla version, vulnerable components with CVE/exploit references, and exposed admin/config paths.
- **Chain from:** run after whatweb/wappalyzer identifies the target as Joomla; feed confirmed component CVEs into manual exploitation or searchsploit/metasploit.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Scan a Joomla site | `joomscan --url https://target` |
| Enumerate components only | `joomscan --url https://target --enumerate-components` |
| Through a proxy | `joomscan --url https://target --proxy http://127.0.0.1:8080` |
| Set a cookie / auth | `joomscan --url https://target --cookie "name=value"` |

---

## ATT&CK

- **T1595.002** — Active Scanning: Vulnerability Scanning
- **T1190** — Exploit Public-Facing Application (confirmed component vulns are the exploitation path)

---

## Caveats

- **Authorization required** — active scanning sends real requests, attributable in target logs.
- **Coverage = its database.** A missing finding can mean "no signature," not "not vulnerable"; the extension database can lag current CVEs.
- Verify version-derived vulns manually — a fingerprinted version is not proof the vulnerable code path is reachable.
- Joomla-only. Point cmseek at a target when the CMS is Drupal/other or unknown.
