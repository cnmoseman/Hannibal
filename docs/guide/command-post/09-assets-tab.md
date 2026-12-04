# Assets tab

> [Documentation](README.md) / Assets tab

**What it is.** The triage surface. Where the [Overview tab](06-overview-tab.md) counts findings, the Assets tab collapses them into **one row per asset**, carrying the worst severity on it, how many findings it has, its technology tags and CVEs, whether any CVE is known-exploited, a priority score, and which operators are already on it. You filter, multi-select, and bulk-assign from the grid, and open any asset for a full detail view.

[![The Assets tab for the Cannae demo engagement: every host ranked worst-first with priority, detected stack, CVEs, severity and the operator on it](../../../docs/guide/assets/cp-assets-crop.webp)](../../../docs/guide/assets/cp-assets.webp)

## The triage grid

Each row is one named asset, most-urgent first:

- **A select checkbox** (for bulk-assign).
- **The asset** name, linking to its detail view.
- **A priority bar**: the composite score (below).
- **Tech chips**: the union of technology tags seen on the asset.
- **CVE chips**: the union of CVE ids, with **KEV** marked.
- **A severity dot**: the worst severity on the asset.
- **"On it" chips**: the initials of any assigned operators.

### The priority score

Priority is deterministic and explainable. A lead can always see *why* a row ranks where it does:

```
priority = severity_base + volume_bonus + kev_surcharge
         = {crit 100, high 70, med 40, low 15, info 5}
         + min(count-1, 10) × 2        # up to +20 for blast radius
         + (25 if any KEV else 0)      # actively exploited jumps the queue
```

So a much-reported high can outrank a lone critical when blast radius matters, and anything with a known-exploited CVE surfaces to the top. Rows sort by priority, then worst severity, then name.

## Filter, select, assign

The filter box matches asset names, tech tags, CVE ids, worst severity, and the `kev` token, so `wordpress` narrows to every WordPress asset and `kev` narrows to everything known-exploited. Tick rows (or the select-all box) and **Assign selected** to bulk-assign them to an operator; each becomes an `asset`-type assignment. The assign dropdown lists only operators **enrolled** in the current engagement.

## The asset detail view

Clicking an asset opens the **tactical bento**, a grid of boxes holding everything the CP knows about that one asset, folded from all its findings:

- **Overview**: asset summary, worst severity, counts.
- **Tech**: the technology stack.
- **Ports**, **CVEs**, **Signals**, **Shodan**, **Security / TLS / Headers**: enrichment the HC pushed in the `data` blob.
- **Screenshots**: any captured references.
- **Coverage**: who's assigned.
- **Funnel data**: the recon-funnel context.
- **Scan Output**: the raw output of the recon funnel's scans against the asset, plus an **Operator Commands** list of the commands operators ran against it from Hannibal's command tab (below).
- **Findings**: every finding on the asset, most-severe first, each with its title, severity, source, CVEs, reporters, and last-seen, plus non-empty detail fields (endpoint, description, remediation, evidence, CVSS, EPSS, CWE, technique, and more).

> [!NOTE]
> The per-asset **host blob** is folded across all the asset's findings, with the freshest carrier winning per field. The HC attaches the host enrichment to one carrier finding per asset; the CP merges defensively so a re-key or a partial push can never blank a field another finding still carries.

### Operator commands in Scan Output

Commands an operator runs by hand in Hannibal's command tab are attributed to the matching asset and listed under **Operator Commands** in its Scan Output box. Each entry shows the command line, the target, the operator, the exit code and the time, with the command's output collapsed under an **Output** toggle, as on the Audit tab. Blocked attempts are listed too, tagged *blocked*.

Attribution works on the resolved target, not just the string the operator typed:

- **Resolved on the operator's box.** When the command runs, Hannibal resolves its target there and then (hostname to IP, plus the URL when the target carried a scheme) and records the result with the command. The CP never does its own DNS lookup, so a name that resolves differently from the server's network, or stops resolving later, still lands on the right asset.
- **Matched by hostname, IP or URL.** The CP matches each command against the asset's hostname, its IP and any URL it knows, so a command aimed at an IP lands on the asset named for that IP's hostname. Older commands synced before resolution was recorded still match by their raw target.
- **Ad-hoc targets get a card.** A target you only ran an ad-hoc command against, with no funnel data or findings, still gets its own asset card. A hostname-targeted and an IP-targeted command against the same host share one card.

Output is capped at **8,000 characters per command**; longer output is cut there and marked *(truncated · N chars)*. The full, untruncated output stays in the operator's tamper-evident audit log (see the [Audit tab](15-audit-chain.md)). Command output is stored like the audit log's output: encrypted at rest when the CP's [at-rest encryption](../deploy-aws.md#11-hardening-follow-ups-not-blocking) (`COMMAND_POST_BLOB_ENCRYPTION`) is on, plain otherwise. It is loaded only when you open an asset, never in the dashboard's periodic refresh.

## Tips & gotchas

- **Priority is blast-radius-aware.** A high with many findings can beat a lone critical. That is intentional. The score is right there in the bar if it surprises you.
- **The grid is named assets only.** Findings with no asset land in the "(unattributed)" bucket in metrics and never get a triage row. They are not an assignable target.
- **Scan Output shows what was run, the Audit tab proves it.** The per-asset command list is a convenience view. For the verifiable, hash-chained record of a command, use the [Audit tab](15-audit-chain.md).
- **KEV drives ranking, not just display.** A known-exploited CVE adds a flat surcharge, so KEV assets cluster at the top regardless of count.

---
**Related:** [06. Overview tab](06-overview-tab.md), [08. Coverage tab](08-coverage-tab.md), [13. The sync protocol](13-sync-protocol.md)
