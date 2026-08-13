# Deconfliction

> [Documentation](README.md) / Deconfliction

**What it is.** The anti-collision view. On a multi-operator engagement the expensive mistake is two operators unknowingly hammering the same target. Deconfliction groups every assignment by target and surfaces the **collisions** (targets with more than one operator on them) first, so the lead can redistribute before effort is wasted. It lives as a card on the [Operators tab](07-operators-tab.md) and is also exposed to operators read-only.

## The collision map

Assignments are grouped by `(engagement_id, normalized target value)`, per engagement and case-insensitive on the value, so the same IP under two different engagements is never a false collision. Each group shows:

- **The target value** and its **types** (a target can be assigned as both a `host` and an `ip`, say).
- **The operators on it**, each with their current status. Status is last-write-wins per operator, so re-assigning updates rather than duplicates.
- **A collision flag** when more than one operator is on the target.

Rows sort collisions first, then by how many operators are on the target: the lead's redistribution worklist, top-down.

## Two audiences, one map

- **The lead** sees deconfliction on the Operators tab and exports it (below).
- **Operators** can pull the *same* read-only map for their engagement over mTLS (`GET /v1/assignments/team`), so an operator can self-deconflict before touching a shared target. They see who's on what; they cannot change anyone's assignments but their own status. See [API reference](18-api-reference.md).

## CSV export

**Export** downloads the deconfliction map as CSV, a report-ready artifact with deterministic formatting. Columns: `engagement_id`, `target`, `target_types`, `operator_count`, `collision` (yes/no), and `operators` (each rendered `op:status`). The engagement id in the filename is sanitized to a filename-safe slug, which also blocks header-injection via a crafted engagement name.

> [!NOTE]
> The deconfliction map always spans **all** operators on the engagement, even when a lead is filtering the assignments view to one operator. Collision detection would be meaningless on a single-operator slice, so the map ignores that filter.

## Tips & gotchas

- **Collisions aren't always wrong.** Two operators on one target can be deliberate (pair work). The map surfaces it so the decision is *conscious*, not accidental.
- **Normalization prevents false alarms and false negatives both.** `8.8.8.8` and `8.8.8.8` collide even if entered with different casing/whitespace; the same value under a different engagement does not.
- **Export is deterministic.** Same assignments in, byte-identical CSV out. Safe to diff across runs or drop into a report.

---
**Related:** [07. Operators tab](07-operators-tab.md), [08. Coverage tab](08-coverage-tab.md), [18. API reference](18-api-reference.md)
