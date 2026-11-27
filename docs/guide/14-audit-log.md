# Audit log

> [Documentation](README.md) / Audit log

**What it is.** The audit log is Hannibal's immutable record of activity: the right-hand panel that lists every command executed for an engagement, with its target, output, exit code, and the source IP it ran from. It's append-only: entries are written once and never edited, so the log is a faithful account of what was done.

## What gets recorded

Each entry captures:

- **Event type**: `executed`, `blocked`, and (for the approval flow) `proposed`, `approved`, `rejected`.
- **Command**: the exact command line.
- **Target**: the resolved target it touched, where known.
- **Agent**: who ran it: the operator, or a named agent (`surus`, `osint-passive`, `active-funnel`, …). This carries the provenance.
- **Source IP**: the public egress IP a target would see the traffic coming from.
- **Output** and **exit code**: for commands run through the executor.
- **Timestamp**.

Everything is written to two places at once: an append-only `audit_log` table in SQLite (which the UI and reports read), and an append-only `audit.log` file (JSON, one record per line). The file gives you a durable, greppable trail independent of the app.

## Reading the log

The panel offers two views, toggled in its header:

- **List**: the executed commands, newest first. Click a row to expand its full command and output; each has a copy button for the command, and another for the output. Exit code shows green for `0`, red otherwise, and the source IP is shown as `src:` when known.
- **Timeline**: a chronological rail of proposed and executed events, grouped by day (Today / Yesterday / date) with relative times ("5m ago").

A **search box** above the list filters either view as you type, matching on the command, target, or agent name.

The log **auto-refreshes every five seconds**. Refreshes are silent and skipped entirely when nothing changed, so an idle log never flickers.

## Coverage: what routes through the audit trail

Not every command reaches the log by the same path, and it's worth knowing the difference:

1. **Executor commands.** Anything you run through the [Commands](07-commands.md) tab (or that the chat runs) goes through the command executor, which records the command **with its output and exit code**.
2. **OSINT recon subprocesses.** Passive/active recon and the [Active funnel](08-osint.md) spawn their CLI tools (theHarvester, subfinder, nuclei, and the rest) directly, outside the executor. A dedicated wrapper routes those through the audit trail too, recording the exact argv at spawn time; but because the argv is logged when the process *starts*, these entries carry **no output or exit code** (those fields stay empty). Their provenance is in the agent name.
3. **Keyed-API calls.** OSINT enrichment that reaches an external service over HTTP rather than a subprocess (Shodan, Censys, AbuseIPDB, Dehashed) is also audited by that same wrapper. It records the service and endpoint URL **only, never the credential**, which travels in headers/params the logger doesn't touch.

A [Surus](09-surus.md) recon run drives the same passive and funnel code, so its steps land here through the same wrapper, attributed to the agent that ran them.

> [!NOTE]
> An `executed` entry with output and an exit code came through the executor. An `executed` entry with a command but no output/exit code is an OSINT subprocess or API call logged at spawn; that's expected, not a gap.

## Source IP

The **source IP** is the public egress address a target would observe, resolved once per run and reused, so concurrent tools don't each trigger the lookup. It ties every recorded action back to the host it actually came from, which matters when your traffic must originate from an authorized, agreed-upon address.

## Tips & gotchas

- **The log is append-only.** There is no edit or delete of individual entries in the UI; it's meant to be a trustworthy record. (Deleting an engagement cascades away its whole audit trail; that's the only removal path.)
- **Run tools through Hannibal** so they're captured; anything you run in a separate terminal bypasses the trail and won't appear in the log or the [report](12-report.md).
- **The `audit.log` file is the durable copy.** If you need the record outside the app, read that file; it mirrors every event the UI shows.
- **Timestamps honour your [Settings](13-settings.md)**: the 12/24-hour and timezone choice applies here.

---
**Related:** [07. Commands](07-commands.md), [15. Authorization & safety](15-authorization-and-safety.md), [08. OSINT](08-osint.md), [12. Report](12-report.md)
