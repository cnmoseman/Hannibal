# Coverage tab

> [Documentation](README.md) / Coverage tab

**What it is.** The lead's "are we covering the ground?" view. It answers three questions at a glance: how much of the engagement's asset surface has someone on it, how far each operator has gotten through their assignments, and which high-priority assets have **nobody** on them. It reconciles the metrics, the asset grid, and the assignments into one picture.

[![The Coverage tab for the Cannae demo engagement: assets covered, operator progress, priority gaps and the per-asset coverage table](../../../docs/guide/assets/cp-coverage-crop.webp)](../../../docs/guide/assets/cp-coverage.webp)

## The coverage board

Across the top:

- **A coverage ring**: the percentage of the asset universe that has an operator on it.
- **Assets Covered**: an N / N count (covered assets over the total universe).
- **Assignments tier**: counts of assignments by status: **Assigned**, **In Progress**, **Done**.
- **Attention tier**: the number of **Priority Gaps** (unassigned critical/high assets) and the operator count.

### What "covered" means

The coverage universe is every **named asset that has findings**, *plus* any host / IP / asset an assignment directly targets, so an assigned-but-not-yet-scanned target still reads as covered (someone owns it). An asset is **covered** when it has an operator on it, by either rule. CVE-type assignments are excluded from the universe (a CVE names no single asset), and the "(unattributed)" bucket is excluded from both sides.

> [!NOTE]
> Coverage is about *ownership*, not *completion*. An asset reads covered the moment an operator is assigned or has reported on it. It does not mean the work is done. Completion is what the per-operator progress bars and the assignment statuses track.

## Operator progress

The **Operator Progress** panel shows each operator as a card with a segmented bar: **done** / **in-progress** / **assigned** portions of their assigned targets, with a count. The best status per asset is resolved across assignments (done beats in-progress beats assigned), and CVE assignments fan out to every asset whose CVE set matches, so a "CVE-2021-26855" assignment counts toward every affected host.

## Priority gaps

The **Priority Gaps** panel is the one a lead acts on: named **critical and high** assets with **no operator** on them, top of the list. These are the holes in coverage that matter. Assign one from the [Operators tab](07-operators-tab.md) or by multi-selecting on the [Assets tab](09-assets-tab.md), and it moves out of the gap list on the next poll.

## The all-assets grid

Below the panels, an **All Assets** grid lists every asset with its coverage status chip (**uncovered** / **assigned** / **in-progress** / **done**) behind a live filter box. The filter matches asset names, and the special term `uncovered` narrows to exactly the assets with nobody on them.

## Tips & gotchas

- **Covered ≠ finished.** The ring measures ownership. Use the progress bars and statuses to judge how far along the work is.
- **CVE assignments cover many assets.** One CVE assignment badges every affected host, so a single assignment can lift the coverage ring noticeably.
- **Gaps are critical/high only.** The priority-gap list is deliberately the assets worth a lead's attention, not every uncovered asset. The all-assets grid's `uncovered` filter shows the complete set.

---
**Related:** [07. Operators tab](07-operators-tab.md), [09. Assets tab](09-assets-tab.md), [10. Deconfliction](10-deconfliction.md)
