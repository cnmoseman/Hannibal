# Severity Scale (shared)

The single definition of severity used across Hannibal's LLM-judged findings, so
"critical" means the same thing in the dork classifier, the initial-access ranker, and any
future judge. Emit exactly one of these five lowercase labels — `critical`, `high`,
`medium`, `low`, `info` — nothing else. Rank order, worst first:

- **critical** — Direct, immediate compromise or exposed secrets. Live credentials, private
  keys, API tokens, a `.env`/config file containing real secrets, an unauthenticated
  database or admin console exposing data, or a confirmed exploitable RCE. An operator can
  act on it right now with no further access needed.
- **high** — Serious exposure that strongly enables compromise but needs a step. An
  identity/remote-access portal (VPN, OWA/Exchange, Citrix, SSO), an exposed admin/login to
  a sensitive system, end-of-life or known-vulnerable software, sensitive internal documents
  (backups, source, internal PDFs/spreadsheets), or an exposed API returning real data.
- **medium** — Noteworthy but not directly sensitive. A generic login form, a config or
  directory listing with no secrets in it, a disclosed software version, a 401/403 implying
  something gated, or a document of uncertain sensitivity.
- **low** — Minor or informational-leaning exposure. Low-sensitivity documents, benign
  metadata, a page that merely reveals a technology, or a finding unlikely to matter on its
  own.
- **info** — No real exposure; recorded for completeness. Generic pages, uncertain hits kept
  for the operator to eyeball, or matches that are contextually benign.

Assignment rules:
- Rate by the WORST plausible impact the evidence supports — not the best case.
- Do not inflate: an *empty* or placeholder file, a 404, or a bare login wall with nothing
  behind it is NOT high or critical.
- When genuinely unsure between two levels, pick the LOWER one and let the evidence justify
  any escalation.
