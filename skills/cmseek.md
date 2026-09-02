---
name: cmseek
description: Use this skill whenever a task involves detecting which CMS powers a website and enumerating its exposure — identifying the CMS and version across 180+ platforms (WordPress, Joomla, Drupal, Magento, and many generic CMSs), and where possible enumerating users, plugins, themes, and known issues. Trigger on phrases like "what CMS is this site", "detect the CMS", "enumerate this Drupal site", "identify and scan the CMS", "cms detection", or any mention of cmseek / CMSeeK directly — even if unnamed, when the CMS is unknown or is Drupal/other (not WordPress or Joomla). For WordPress use wpscan; for Joomla use joomscan; use cmseek for detection-first and the long tail of CMSs.
---

# CMSeeK

## What It Is

CMSeeK is a CMS detection and enumeration tool covering 180+ content management systems. It fingerprints the CMS and version behind a URL and, where the CMS supports it, enumerates users, plugins, themes, and flags known issues. It is the detection-first, broad-coverage complement to wpscan (WordPress) and joomscan (Joomla) — reach for it when the CMS is unknown or is Drupal/Magento/other.

**Check installed:** `/opt/CMSeeK/.venv/bin/python /opt/CMSeeK/cmseek.py --help`
**No root required.** It makes HTTP(S) requests to the target — active enumeration.

---

## How It Works

1. **Fingerprint** — inspects headers, cookies, meta tags, paths, and generator markers to identify the CMS.
2. **Version detection** — reads version markers for the detected CMS.
3. **Enumeration** — for supported CMSs (e.g. WordPress/Drupal), enumerates users, plugins, and themes.
4. **Report** — prints a summary to stdout and writes a machine-readable `cms.json` under `Result/<host>/`.

**Default behavior** (`cmseek.py -u <t>`): detect the CMS and run the enumeration the detected CMS supports.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess by ABSOLUTE venv path — `/opt/CMSeeK/.venv/bin/python /opt/CMSeeK/cmseek.py -u <target>`. CMSeeK is NOT apt/pip packaged; scripts/setup.sh clones it to `/opt/CMSeeK` with a self-contained venv, so the bare `python3 cmseek.py` would not resolve from the app CWD (same pattern as adwshound).
- **Privileges:** none.
- **Active CMS enumeration:** sends requests; visible in logs. Keep behind engagement authorization (tier 2 — operator confirm).
- **Findings:** detected CMS + version, enumerated users/plugins/themes, and flagged issues in `cms.json`.
- **Batch/non-interactive:** add `--batch` (and `--follow-redirect`) so it does not stop for a prompt.
- **Chain from:** run early against a web target to route to the right CMS-specific scanner (wpscan/joomscan) once the CMS is known.

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Detect + enumerate a URL | `cmseek.py -u https://target` |
| Non-interactive, follow redirects | `cmseek.py -u https://target --follow-redirect --batch` |
| Scan a list of sites | `cmseek.py -l sites.txt` |
| Re-detect ignoring cache | `cmseek.py -u https://target --clear-result` |

(Prefix each with `/opt/CMSeeK/.venv/bin/python /opt/CMSeeK/`.)

---

## ATT&CK

- **T1595.002** — Active Scanning: Vulnerability Scanning
- **T1592.002** — Gather Victim Host Information: Software (identifying the CMS and version)

---

## Caveats

- **Authorization required** — active enumeration sends real requests, attributable in logs.
- Detection-first: for deep, CMS-specific vuln coverage, hand off to wpscan (WordPress) or joomscan (Joomla) once the CMS is identified.
- Version/plugin findings warrant manual confirmation before they drive exploitation.
- Requires the /opt clone + venv from setup.sh; without it the tool shows FAIL in the doctor (expected for /opt tools).
