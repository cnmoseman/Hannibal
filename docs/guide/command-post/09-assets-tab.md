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
- **Findings**: every finding on the asset, most-severe first, each with its title, severity, source, CVEs, reporters, and last-seen, plus non-empty detail fields (endpoint, description, remediation, evidence, CVSS, EPSS, CWE, technique, and more).

> [!NOTE]
> The per-asset **host blob** is folded across all the asset's findings, with the freshest carrier winning per field. The HC attaches the host enrichment to one carrier finding per asset; the CP merges defensively so a re-key or a partial push can never blank a field another finding still carries.

## Tips & gotchas

- **Priority is blast-radius-aware.** A high with many findings can beat a lone critical. That is intentional. The score is right there in the bar if it surprises you.
- **The grid is named assets only.** Findings with no asset land in the "(unattributed)" bucket in metrics and never get a triage row. They are not an assignable target.
- **KEV drives ranking, not just display.** A known-exploited CVE adds a flat surcharge, so KEV assets cluster at the top regardless of count.

---
**Related:** [06. Overview tab](06-overview-tab.md), [08. Coverage tab](08-coverage-tab.md), [13. The sync protocol](13-sync-protocol.md)
