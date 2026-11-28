# Surus: the recon engine

> [Documentation](README.md) / Surus

**What it is.** Surus is Hannibal's autonomous recon engine. It runs the same passive OSINT and active-recon funnel you can drive by hand on the [OSINT and Active tabs](08-osint.md), but as one supervised run: you pick a target, authorize it with a typed oath, and Surus carries the sequence forward, pausing where you told it to.

Surus never does anything louder than the funnel. Per-host scans (nmap, nuclei, and the rest) stay on the Active tab's Scan panel, where you launch them yourself.

## Passive or active

A run has one of two modes, chosen with the cards at the top of the tab:

| Mode | What it runs | Contacts the target? |
|---|---|---|
| **Autonomous Passive** | The passive seed and owner attribution, then finishes. | No. |
| **Autonomous Active** (default) | The passive stages, then the funnel: resolve, liveness, visual, fingerprint, select. | Yes, from Resolve onward. |

The passive stages never send traffic to the target, so the scope gate has nothing to check there. The active stages send packets, so each one runs under the scope gate and the [Stealth Governor](08-osint.md#the-stealth-governor).

## Starting a run

1. Open the **Surus** tab with an engagement selected. The header reads "Surus · recon engine".
2. Pick the mode: **Autonomous Passive** or **Autonomous Active**.
3. Check the **target**. It is pre-filled from the first domain, IP, or CIDR in the engagement's scope.
4. For an active run, choose the **Autonomy** level and the **SELECT auto-promotion cap** (see below).
5. Type the oath, `Hannibal ad portas`, to authorize the run on that target. Case and extra spaces don't matter.
6. Click **Begin passive recon** or **Begin active recon**.

![The Surus set-up screen: mode cards, the target, the autonomy dial, the SELECT auto-promotion cap, and the oath field](assets/hc-surus.webp)

> [!IMPORTANT]
> The oath is checked by the server, not just the form: a start request without it is refused, in both modes. An active run is also refused if its target is not inside the engagement's scope. Only one run can be in flight per engagement.

## The autonomy dial

The dial sets how often an active run stops for you. Passive OSINT runs without pausing at every level, because it never touches the target.

| Level | Active stages | Select |
|---|---|---|
| **Approve Each** | Pauses for your approval. | You pick the hosts. |
| **Approve Per Phase** (default) | Pauses at each stage boundary. | You pick the hosts. |
| **Auto Within Scope** | Runs straight through, paced by the stealth profile. | Promotes the top-scoring hosts, up to the cap. |

> [!NOTE]
> Today **Approve Each** and **Approve Per Phase** behave the same way: both pause at the boundary before each active stage.

The **SELECT auto-promotion cap** applies only to Auto Within Scope. It is the number of hosts, ranked by funnel score, that Surus promotes at the Select stage without asking. The default is 10. Everything below the cutoff stays in the funnel for you to review.

You set the defaults for both in **Settings → Execution & Security → Recon Autonomy**, or in `config.yaml`:

```yaml
recon:
  autonomy: approve-per-phase   # approve-each | approve-per-phase | auto-within-scope
  select_top_n: 10              # hosts auto-promoted at Select under auto-within-scope
```

## Watching a run

Once a run starts, the tab switches to a live view:

- A **status pill** shows `Running`, `Paused` with the stage it is waiting on, or the final status.
- A **status strip** shows the mode, autonomy level, elapsed time, seed count, and Select cap.
- A **stage rail** shows progress in two bands. *Passive · no target traffic* holds Seed and Attrib. *Active · gated funnel* holds Resolve, Liveness, Visual, Fingerprint, and Select.
- A **live log** streams each step as it happens.

When the run reaches a pause, it tells you what it is about to do:

- **Before an active stage:** "Approve the next active stage. It sends packets to the target under the scope gate." Choose **Authorize + run** or **Halt**.
- **At Select:** a list of scored hosts with checkboxes and the score cutoff. Tick the hosts to promote and choose **Authorize + continue**, or **Halt**.

When the run finishes, **Open Recon Report** opens the engagement's [Recon Report](12-report.md#the-recon-report), and **New run** resets the tab.

## Stopping and resuming

- **Halt** stops the run immediately, including the probe that is in flight. The funnel keeps what each completed stage produced, so a later run picks up from there instead of starting over.
- **Closing the tab or losing the connection** does not stop the run. It carries on server-side; reopen the engagement to reconnect.
- **An abandoned run** that has sat for 30 minutes is marked expired the next time you start one, and the new run resumes from the saved funnel.

> [!WARNING]
> A run has no time, host, or request cap of its own yet. What bounds it is the Select cap, the stealth profile's pacing, and the pauses the autonomy dial gives you. On a large scope, prefer **Approve Per Phase** and a quiet stealth profile, and stay near the Halt button.

## Scope never widens on its own

Owner attribution turns up domains and network ranges that may belong to the target organization. Surus shows these as candidates for review and stops there. Nothing is added to the engagement's scope unless you add it yourself, from the Scope Expansion panel on the OSINT tab.

## Scope gating and audit

Every active stage goes through the same executor as a command you type, so it is checked by the scope gate and recorded in the [audit log](14-audit-log.md). The operator setting that relaxes scope enforcement for the Commands tab does not apply here: an autonomous run is always scope-gated.

## Tips & gotchas

- **Start with a passive run.** It costs the target nothing and gives the active run a better seed.
- **Set the stealth profile first.** The profile on the Active tab's funnel is what paces an active run.
- **Auto Within Scope still stops at scope.** It removes the approval pauses, not the scope gate.
- **The Report tab still has a "Surus Report" card.** It belongs to the earlier, louder Surus scan and stays disabled unless an engagement has data from it. The report for a recon run is the **Recon Report**.

---
**Related:** [08. OSINT](08-osint.md), [12. Report](12-report.md), [15. Authorization & safety](15-authorization-and-safety.md), [13. Settings](13-settings.md)
