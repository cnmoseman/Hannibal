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
5. For an active run, click **Preview scope + footprint**. The oath field stays locked until you have (see [The preview](#the-preview)).
6. Type the oath, `Hannibal ad portas`, to authorize the run on that target. Case and extra spaces don't matter.
7. Click **Begin passive recon** or **Begin active recon**.

[![The Surus set-up screen: the autonomy dial, the SELECT auto-promotion cap, and the scope and footprint preview with the stealth profile, run caps and the stages that send traffic](assets/hc-surus-crop.webp)](assets/hc-surus.webp)

> [!IMPORTANT]
> The oath is checked by the server, not just the form: a start request without it is refused, in both modes. An active run is also refused if its target is not inside the engagement's scope. Only one run can be in flight per engagement.

## The autonomy dial

The dial sets how often an active run stops for you. Passive OSINT runs without pausing at every level, because it never touches the target.

| Level | Active stages | Select |
|---|---|---|
| **Approve Each** | Pauses before each host's probe, at every active stage. | You pick the hosts. |
| **Approve Per Phase** (default) | Pauses at each stage boundary. | You pick the hosts. |
| **Auto Within Scope** | Runs straight through, paced by the stealth profile. | Promotes the top-scoring hosts, up to the cap. |

Under **Approve Each** the unit is one host at one stage: you approve the resolve for a host, then its liveness check, and so on, and only that host is probed. With many hosts that is many approvals; there is no "approve the rest of this stage" shortcut.

The **SELECT auto-promotion cap** applies only to Auto Within Scope. It is the number of hosts, ranked by funnel score, that Surus promotes at the Select stage without asking. The default is 10. Everything below the cutoff stays in the funnel for you to review.

You set the defaults in **Settings → Execution & Security → Recon Autonomy**, or in `config.yaml`:

```yaml
recon:
  autonomy: approve-per-phase   # approve-each | approve-per-phase | auto-within-scope
  select_top_n: 10              # hosts auto-promoted at Select under auto-within-scope
```

## The preview

Before an active run, Surus shows what the run would do without doing any of it. **Preview scope + footprint** reads the engagement's scope, the saved funnel, and your settings, and sends nothing to the target. It shows:

- the target and whether it is in scope,
- how many hosts are already in the funnel, and whether that is over the host cap,
- which stages will send traffic,
- the stealth profile in effect, with its request rate, concurrency, and per-host gap,
- the run caps.

The oath field unlocks once the preview has loaded for the current target. Change the target and you preview again. A passive run needs no preview.

## Run caps

Every run is bounded by five caps. A run that reaches one stops on its own: work in flight is cancelled, the funnel keeps the progress already saved, and the run ends as **capped**, naming the cap that stopped it. Start a new run to carry on from where it stopped.

| Cap | Default | What it limits |
|---|---|---|
| **Time cap** | 60 min | Time the run spends actually working. Time spent paused, waiting for your approval, does not count. |
| **Host cap** | 500 | Hosts and IPs a run may carry into the active funnel. A larger cohort stops the run before any active stage sends traffic. |
| **Request cap** | 5000 | The run's footprint: every request the Stealth Governor paces one by one, plus one per host handed to each batched pass (liveness probe, fingerprint enrichment, screenshots). |
| **Passive API budget** | 5000 | External calls the passive phase may make: each outbound request (keyed or keyless) and each recon tool it launches. A call over the budget is refused, and the run stops before the active funnel starts. |
| **Consecutive-failure cap** | 5 | Failures in a row with no passing probe between them: tool errors, or the target pushing back with a 403, a 429, or a WAF challenge. A host that simply does not answer is not a failure. |

Caps can only stop a run sooner. They cannot be switched off, and none of them loosens the scope gate, the oath, or the Stealth Governor. Set them right on the Surus tab: the **Run settings** button at the top right opens a menu with all five caps (hover it to see the current values in one line; Escape or a click outside closes it). They are the same values as **Settings → Execution & Security → Recon Autonomy → Run caps**, so a change in either place applies to every run from then on. Editing a cap clears a loaded preview, so load it again before typing the oath. In the app the time cap is entered in minutes (1 to 1440). You can also set the caps in `config.yaml`, where the time cap is in seconds:

```yaml
recon:
  time_cap_secs: 3600             # 60-86400
  max_hosts: 500                  # 1-10000
  max_requests: 5000              # 1-1000000
  max_api_calls: 5000             # 1-100000
  max_consecutive_failures: 5     # 1-100
```

> [!NOTE]
> The request cap is an approximation. A batched pass is charged one request per host before it starts, though one host can cost several packets (more than one port, both HTTP and HTTPS) or none. If the batch would go over the remaining budget, it is not started. The passive API budget counts every outbound request the passive sweep makes (keyed APIs, and keyless lookups such as DNS-over-HTTPS, certificate transparency, RDAP, ARIN, SEC and Wayback) plus one per recon tool it launches, however many requests that tool makes. Lookups through the system's own DNS resolver are not counted.

> [!TIP]
> A run stopped by the passive API budget keeps the hosts it had gathered so far. The next run carries on from that partial cohort, so raise the budget and run a fresh passive sweep if you need the full picture.

## Watching a run

Once a run starts, the tab switches to a live view:

- A **status pill** shows `Running`, `Paused` with the stage it is waiting on, or the final status.
- A **status strip** shows the mode, autonomy level, elapsed time, seed count, Select cap, and the run caps.
- A **stage rail** shows progress in two bands. *Passive · no target traffic* holds Seed and Attrib. *Active · gated funnel* holds Resolve, Liveness, Visual, Fingerprint, and Select.
- A **live log** streams each step as it happens.

When the run reaches a pause, it tells you what it is about to do:

- **Before an active stage** (Approve Per Phase): "Approve the next active stage. It sends packets to the target under the scope gate." Choose **Authorize + run** or **Halt**.
- **Before a single host's probe** (Approve Each): "Approve the next probe: *stage* on *host*. Only this host is probed, under the scope gate." It also shows how many hosts are still waiting at that stage.
- **At Select:** a list of scored hosts with checkboxes and the score cutoff. Tick the hosts to promote and choose **Authorize + continue**, or **Halt**.

When the run finishes, **Open Recon Report** opens the engagement's [Recon Report](12-report.md#the-recon-report), and **New run** resets the tab.

## Stopping and resuming

- **Halt** stops the run immediately, including the probe that is in flight. The funnel keeps what each completed stage produced, so a later run picks up from there instead of starting over.
- **Closing the tab or losing the connection** does not stop the run. It carries on server-side; reopen the engagement to reconnect.
- **An abandoned run** that has sat for 30 minutes is marked expired the next time you start one, and the new run resumes from the saved funnel.

## Scope never widens on its own

Owner attribution turns up domains and network ranges that may belong to the target organization. Surus shows these as candidates for review and stops there. Nothing is added to the engagement's scope unless you add it yourself, from the Scope Expansion panel on the OSINT tab.

## Scope gating and audit

Every active stage goes through the same executor as a command you type, so it is checked by the scope gate and recorded in the [audit log](14-audit-log.md). The operator setting that relaxes scope enforcement for the Commands tab does not apply here: an autonomous run is always scope-gated.

## Tips & gotchas

- **Start with a passive run.** It costs the target nothing and gives the active run a better seed.
- **Set the stealth profile first.** The profile on the Active tab's funnel is what paces an active run.
- **Auto Within Scope still stops at scope.** It removes the approval pauses, not the scope gate or the run caps.
- **Approve Each is slow on purpose.** It asks once per host per active stage, so reserve it for a small cohort.
- **The Report tab still has a "Surus Report" card.** It belongs to the earlier, louder Surus scan and stays disabled unless an engagement has data from it. The report for a recon run is the **Recon Report**.

---
**Related:** [08. OSINT](08-osint.md), [12. Report](12-report.md), [15. Authorization & safety](15-authorization-and-safety.md), [13. Settings](13-settings.md)
