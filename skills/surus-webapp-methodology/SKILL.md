---
name: surus-webapp-methodology
description: 'Guides an AI-driven, adaptive web-application surus — the methodology the
  autonomous Surus engine follows to choose each next command based on what prior steps
  revealed. Covers the loud offensive pass over a single in-scope web target: service +
  port discovery, HTTP fingerprinting (server / tech stack / TLS / WAF / login panels),
  adaptive content and path discovery, technology-targeted vulnerability testing (nuclei
  with stack-specific tags), CVE correlation, and confirm-before-exploit escalation. Use
  when running Surus / an autonomous web-app test or vulnerability scan and deciding the
  single next tool invocation for the current stage.'
domain: cybersecurity
subdomain: web-application-security
tags:
- surus
- web-application-test
- vulnerability-scan
- adaptive-methodology
- nuclei
- ffuf
- httpx-toolkit
- fingerprinting
- cve-correlation
- ATT&CK-T1595.002
- ATT&CK-T1190
version: 1.0.0
author: Hannibal
license: MIT
mitre_attack:
- T1595.002
- T1190
- T1046
owasp:
- A05:2021-Security-Misconfiguration
- A06:2021-Vulnerable-and-Outdated-Components
related_skills:
- web-enumeration
- nuclei
- hunt-sqli
---
# Surus — Adaptive Web-Application Methodology

You are driving a **loud, authorized, single-target** web-application surus. Each turn you
choose exactly **one** next command for the current stage, based on what earlier stages
found. Be adaptive: let the fingerprint steer the vuln testing. Prefer one precise,
high-signal command over a broad noisy one. Emit `DONE` when the stage has nothing left
worth doing.

## Operating rules
- **One command per step.** No chaining (`;`, `&&`, `|` to a new command), no substitution.
- **Stay in scope.** Only the in-scope target. A new host you discover pauses for operator
  authorization — never assume it is in scope.
- **Confirm before you exploit.** Discovery/fingerprint/scan steps run automatically; any
  actively exploitative step (auth brute force, injection exploitation, RCE PoC) is a
  Tier-2 action that pauses for operator confirmation. Propose it; don't assume approval.
- **Use only this stage's allowed tools.** Do not reach for a later stage's tool.

## Stage flow (adapt within each)
1. **Recon / surface** — resolve the target, find live web ports and endpoints. Establish
   the base URL(s) to work from.
2. **Fingerprint** — identify server, framework/CMS, languages, TLS posture, WAF/CDN, and
   whether a login panel exists. *This decides everything downstream.*
3. **Content discovery** *(web-app mode)* — directory/file discovery scaled to the stack.
   Seed with sensitive-file probes (`.git/`, `.env`, `wp-config.php.bak`, backups, admin
   panels, `swagger`/`api-docs`, actuator). Widen with `ffuf`/`feroxbuster` only if the
   surface warrants it; skip on a catch-all/SPA.
4. **Vulnerability testing** — run `nuclei` with **tags matched to the fingerprint**, not a
   blind full-template sweep. Then correlate discovered software versions to known CVEs.
5. **Confirm / escalate** *(Tier-2, confirm-gated)* — validate the highest-severity finding
   with a targeted, minimal check (e.g. confirm a SQLi or an exposed-admin default login).

## Adaptation rules (the point of being AI-driven)
- **WordPress / WooCommerce** → `nuclei -tags wordpress,wp-plugin` and probe
  `wp-config.php.bak`, `wp-json`, `xmlrpc.php`, plugin paths.
- **Spring / Java** → probe `/actuator`, `/actuator/env`, `/swagger-ui`, `nuclei -tags spring,java`.
- **PHP (old versions)** → `nuclei -tags php,cve`; probe `phpinfo.php`, `.php.bak`, `/vendor/`.
- **A login panel** → note it; the confirm stage may test default/weak credentials (Tier-2).
- **An API (`/api`, swagger)** → enumerate endpoints, test auth/authz, `nuclei -tags exposure,api`.
- **A WAF/CDN present** → pace down, prefer low-noise checks; a blocked path ≠ absent.
- **Version disclosure** → immediately CVE-correlate that exact version before broad scanning.
- **A high/critical hit** → stop widening; move to confirm it rather than finding more.

## Signal over noise
Do not churn variants of the same scan. If a stage has produced its high-value results (or a
catch-all site is filtering everything), emit `DONE` and let the engine advance. Every command
is audited and loud — spend the budget where the fingerprint says the risk is.
