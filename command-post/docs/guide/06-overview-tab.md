# Overview tab

> [Documentation](README.md) / Overview tab

**What it is.** The default tab: a live scorecard for the selected engagement. A headline **command board** answers "what needs attention right now," and a grid of panels below it breaks the engagement down by severity, exploitability, blast radius, tooling, coverage, tempo, and time. Every figure is computed server-side by the metrics rollup and refreshed on the 8-second poll.

[![The Command Post Overview tab for the Cannae demo engagement: 85 findings across 26 assets, severity breakdown, CVEs, top assets and findings by tool](../../../docs/guide/assets/cp-overview-crop.webp)](../../../docs/guide/assets/cp-overview.webp)

## The command board

The board across the top is the five-second read:

- **Headline**: total **findings**, with a sub-line "across N assets · N operators."
- **Act-now tier**: **Priority (C+H)** (critical + high count), **Known-Exploited** (the KEV count: CVEs on your findings that appear in the known-exploited catalogue), and **Exploitable** (findings flagged exploitable).
- **Progress tier**: **Commands** (activity ingested from operators) and **Report-Ready** (findings promoted for the deliverable).

## The panel grid

### Severity
A donut of the severity mix (critical / high / medium / low / info, plus an "unknown" bucket for anything non-canonical), with a legend and the center total. Nothing is silently dropped. An unrecognized severity still shows in the ring.

### Exploitability & CVEs
Three boxes (**exploitable**, **not exploitable**, **unassessed**) from each finding's `data.exploitable` tri-state. Alongside them, the top CVEs as chips, with **KEV**-flagged CVEs marked. KEV is tracked **per-CVE, not per-finding**: if any finding carrying a CVE marks it known-exploited, that CVE reads KEV everywhere it appears.

### Top Assets
The blast-radius view: assets ranked by finding count, each bar colored by its worst severity, with the initials of any assigned operators badged on it. This is the same asset model the [Assets tab](09-assets-tab.md) expands.

### Findings by Tool
A bar chart of findings by `source` (the tool that produced them): the top tools by volume.

### Coverage
A compact version of the [Coverage tab](08-coverage-tab.md): per-operator target chips colored by assignment status, plus the **unassigned priority** gaps (critical & high assets with no operator on them). The panel hint reads "who's on what · N/N assets covered."

### Command Tempo
A donut of executed vs. blocked commands plus a per-agent breakdown, from the activity operators push. The blocked count is trusted as-pushed: a single source of truth from the activity feed.

### Discovery Timeline
A per-day spark chart of findings (in the accent color) versus commands (in blue), so you can see when discovery happened.

### Operators
Bars of findings contributed per operator, from the unioned `reported_by` across all aggregates. (Commands are not operator-attributed, so this counts findings.)

### Audit Integrity
A three-state badge combining a live `verify_chain` over the management audit log with reconciliation against the off-box mirror: **VERIFIED** (self-consistent *and* reconciled), **TAMPERED** (self-inconsistent, or the mirror diverged / lost its tail — investigate as an incident), and **LOCAL_ONLY** (self-consistent but the mirror is still pending or unreachable, so a wholesale rewrite is not yet ruled out). When no off-box mirror is configured the badge falls back to its legacy self-consistency-only rendering. See [Audit chain](15-audit-chain.md).

## The KPI definitions

The board's numbers come straight from the metrics `kpis`: `findings`, `critical_high`, `kev`, `assets`, `commands`, `operators`, `techniques` (distinct ATT&CK technique ids seen), `tactics` (distinct real tactics, capped at the 14 so "of 14" can never overflow), `promoted`, and `exploitable`.

> [!NOTE]
> ATT&CK coverage is derived from each finding's `data.technique` id, mapped to its kill-chain tactic. An unrecognized technique folds into an "Other" bucket that is deliberately excluded from the "of 14 tactics" count, so synthetic entries never inflate coverage.

## Tips & gotchas

- **KEV is per-CVE.** One KEV occurrence marks that CVE known-exploited across the whole board, even where a later finding didn't set the flag.
- **"Unassessed" exploitability is the default.** A finding only counts as exploitable/not-exploitable if the HC set `data.exploitable`; everything else is unassessed, not "safe."
- **The timeline uses discovery time.** It buckets findings by `created_at`/`first_seen`, not by when the push arrived, so a batch import lands on the right days.

---
**Related:** [09. Assets tab](09-assets-tab.md), [08. Coverage tab](08-coverage-tab.md), [15. Audit chain](15-audit-chain.md)
