# Dork Finding Classification Rubric (shared)

Shared judging criteria for classifying Google-dork search hits during OSINT recon. All
three dork runners (snippet judge, agentic verifier, AI-search runner) prepend this so they
classify the SAME hit the same way. This file owns the JUDGING CRITERIA and the VOCABULARY
only — each runner keeps its own input format and output JSON shape.

## The genuine-match test (keep vs. drop)

Keep a result only if it is GENUINELY the kind of resource the dork hunts for — an actual
matching resource, not a page that merely mentions the keywords in passing and not generic
boilerplate. Be conservative: a 404, a placeholder, an empty file, a bare login wall with
nothing behind it, or an unrelated page is NOT a real finding. When in doubt, drop it or
rate it low — a false positive wastes an operator's time.

## Category — assign exactly one of these three

Use these exact lowercase strings:

- **login_portal** — a login / sign-in / admin / SSO / authentication page.
- **document** — a file or document: pdf, `.env`, config, backup, spreadsheet, source code,
  archive, log, database dump, etc.
- **other** — anything else that is a real finding but not a login page or a document:
  an exposed database, API endpoint, camera, git repo, dashboard, directory listing, etc.

If a hit is both a document and a portal, pick the one that carries the exposure (an exposed
`.env` is a `document`; an admin login page is a `login_portal`).

## Severity — assign exactly one

Use the shared five-level scale (worst first): `critical`, `high`, `medium`, `low`, `info`.
See `severity_scale.md` for the full definitions. Rate by the WORST plausible impact the
evidence supports; do not inflate an empty or placeholder hit.

Concrete calibration for dork findings:
- **critical** — exposed real secrets/credentials/private keys; a `.env`, config, or backup
  that actually contains live secrets; an unauthenticated database, admin console, or git
  repo exposing internal data.
- **high** — sensitive internal documents (backups, source, internal spreadsheets/PDFs); an
  admin/login portal to a clearly sensitive system (VPN, webmail, cloud console); an exposed
  API returning real data.
- **medium** — a generic login portal; a config file or directory listing with no secrets
  visible; a document of uncertain sensitivity.
- **low** — low-sensitivity documents; a page that mainly reveals a technology or benign
  metadata.
- **info** — generic or contextually benign hits kept only for completeness.

## Reminders

- Emit ONLY the exact category and severity strings above — any other value is discarded and
  defaulted downstream.
- Judge the evidence you actually have (fetched content beats a snippet); never invent
  details you did not see.
