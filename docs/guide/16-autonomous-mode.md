# Autonomous mode

> [Documentation](README.md) / Autonomous mode

> [!NOTE]
> This page describes the older Autopilot tab, a web-application assessment engine that is hidden by default and is not part of Hannibal's recon scope. For autonomous **recon**, see [Surus](09-surus.md).

**What it is.** Hannibal can run a web-application security assessment on its own: point it at an in-scope target and it advances through a staged playbook, running each step itself, pausing for you at the dangerous ones, and distilling findings into a dedicated report. It is hidden behind a flag by default; this page documents it in full.

## Two autonomy levels

Hannibal exposes one shared step-loop engine (*propose, run, ingest result, propose next*) at two levels of autonomy. They differ in who is in the loop.

- **L2: chat guided loop (operator-in-the-loop).** In [Hannibal Chat](06-hannibal-chat.md)'s Advise mode, running a suggested command with "Run & advise next" auto-continues the Advisor with the fresh result, so it immediately recommends the next step. You still click to run each *next* command; nothing executes without you. This is the fast, guided loop, and it is available in normal chat with no flag.
- **L3: the Autopilot tab (fully autonomous).** Aimed at an in-scope web app, the L3 engine auto-advances through the whole playbook, running each step itself until a stop condition. This is the hidden "Autonomous Engagement" surface this page focuses on.

Both reuse the same execution round-trip: `scope_gate` and `command_lint` gate every command, and everything lands in the audit trail. So L3 is not a second, looser path. It is the same enforced pipeline with the human moved out of the per-step loop.

> [!NOTE]
> L3 is documented in the PRDs `docs/prd/autonomous-loop.md` and `docs/prd/l3-autonomous-engine.md`, and its design decisions are recorded as ADRs `docs/adr/0001` through `docs/adr/0006`. This page cites them inline where they apply.

## Enabling the Autopilot tab

The Autopilot tab is hidden by default (the app was repositioned away from "auto-pentest"). It is gated by a browser localStorage flag read in `frontend/src/App.tsx`:

```js
localStorage.setItem('redteam.showAutopilot', '1')
```

Set that key to `'1'` in your browser's developer console and reload. The `Autopilot` tab appears at the end of the tab bar; unset it (or set any other value) to hide it again. The flag is per-browser, so it does not affect anyone else using the same server.

The Autopilot surface lives inside the same "Autonomous Engagement" console (`HannibalPanel.tsx`) that hosts the methodology gate, so enabling the flag reveals both the run controls and the methodology review below them.

## The methodology gate (mandatory)

An L3 run cannot start until the engagement's methodology is human-approved. This is the [Authorization & safety](15-authorization-and-safety.md) methodology gate, surfaced right in the console:

1. **Generate.** The AI drafts a phase-by-phase methodology from your engagement config.
2. **Edit.** You revise it. Any edit resets it to a fresh draft and clears prior sign-off.
3. **AI review.** An AI reviewer checks it for completeness and scope/safety. It either passes (awaiting your approval) or returns a concrete issue list to fix.
4. **Approve.** Only after the AI review passes can you approve. Approval unlocks the run.

Until you approve, the Autopilot runner shows a gated message ("Approve the engagement methodology below before the autonomous run can start"). If you change scope after approving, the approval goes stale and the run re-locks until you re-review.

## The pre-run authorization gate

With the methodology approved, starting a run is a deliberate two-part act (ADR 0002, `src/autopilot/gate.py`):

1. **Prepare (resolve + summarize).** Click "Prepare autonomous run." Hannibal resolves the target from the engagement scope, checks it with `scope_gate`, and shows a pre-run summary you authorize against:
   - **Target**: the host/URL it will run against (defaults from scope `domains`, then `ips`).
   - **In scope**: a yes/no with the matched scope reason. If the target is **not** in scope, the run is blocked here and no phrase can override it.
   - **Tier ceiling**: Tier 1 (passive only) or Tier 2 (exploitation, confirm-gated).
   - **Stages**: the ordered playbook this run will walk.
   - **Tools**: the enabled tools that will actually run.
   - **Budget**: the step cap and time cap for the run.
2. **Speak the oath.** Instead of a single click, you type a fixed authorization phrase, **`Hannibal ad portas`** (case- and whitespace-insensitive), to start. This proves deliberate intent and prevents an accidental-click launch.

> [!IMPORTANT]
> The typed phrase is an intent signal, not a scope override. `scope_gate` remains the sole authority for *which* target may be hit; an out-of-scope target is refused before the phrase is even checked. The phrase only confirms that you mean to unleash the engine on the in-scope target shown in the summary (ADR 0002).

## How a run proceeds: the staged playbook

The L3 loop is a **hybrid** of a fixed skeleton and LLM choice (ADR 0003, `src/autopilot/loop.py`). A deterministic stage skeleton fixes the order and the safety tier of each stage; the LLM chooses and parameterizes the tools *within* the current stage.

The stages, in order:

1. **Recon / liveness**: is the target up, what's served (e.g. `httpx`). *Tier 1.*
2. **Fingerprint**: tech / CMS / server identification (e.g. `whatweb`). *Tier 1.*
3. **Vuln scan**: non-intrusive signature scanning (e.g. `nuclei` non-intrusive templates, `nikto`). *Tier 1.*
4. **Content discovery**: paths and endpoints (e.g. `ffuf`, `dirsearch`). *Tier 1.*
5. **CMS enumeration**: if a CMS was fingerprinted (e.g. `wpscan`, `cmsmap` in enumerate mode). *Tier 1.*
6. **Targeted exploitation**: act on flagged parameters/endpoints (e.g. `sqlmap`, intrusive templates, auth attempts). *Tier 2 (pauses for confirm).*

Within a stage the LLM picks which tool applies, sets flags and wordlists, and can decide a stage is not applicable and skip it. It may **not** reorder stages or promote a Tier-2 action into an unattended Tier-1 run; the skeleton and the tiers belong to the engine, not the model. The step selector is constrained to the current stage's allowed tools; a command whose tool belongs to a later stage is discarded.

The effective per-stage tool set is the stage's tools **intersected** with the engagement's enabled `tools` list (ADR 0006). A stage with no enabled tools is skipped rather than erroring.

## The two-tier safety model

Every step is classified into a tier (ADR 0001, `src/autopilot/classify.py`), and the tier decides whether a human confirm is required:

- **Tier 1 (Auto).** Passive recon, enumeration, non-intrusive scanning. These run back-to-back inside the loop with no per-step action from you.
- **Tier 2 (Confirm).** Anything that actively exploits, mutates target state, brute-forces, or attempts authentication. The loop **pauses** and surfaces the exact planned command; it runs only when you click "Confirm and run," or you can Halt.

`scope_gate` and `command_lint` still gate **every** step in **both** tiers; the tier is an *additional* confirm on top, not a replacement for scope enforcement. The classifier is data-driven (a tool's tier comes from its YAML), and it fails safe: an unknown tool defaults to Tier 2 (confirm), so an unclassified tool is never run unattended.

> [!NOTE]
> A second kind of pause exists: if a step's target turns out to be a genuinely new host not in scope, the run pauses for a **scope authorization** ("New host not in scope — authorize and scan?"). Confirming adds that host to the *run's* scope in memory only (it does not persist to the engagement record) and then runs the command. This lets the engine follow a discovered host with your explicit ok, without silently expanding authorized scope.

## Stop conditions and budget

An unattended run is bounded. It ends on the **first** of these (ADR 0004):

- **Stages done**: the playbook completes.
- **Step cap**: a configurable maximum number of executed steps (default 20).
- **Time cap**: a configurable wall-clock budget (default 30 minutes).
- **Hard error**: repeated tool failures past a threshold (three consecutive genuine failures).
- **Out of scope**: a step that fails `scope_gate` for a genuinely new host pauses for authorization; declining stops the run. An out-of-scope condition never silently skips.
- **Operator Halt**: the explicit "Halt run" control, terminal whether the run is running or paused.

Two anti-churn refinements keep a single stage from monopolizing the budget: a per-stage step cap force-advances a stage that keeps proposing "one more" command, and environment errors (a missing wordlist or binary, exit 127) are surfaced but do **not** count toward the fatal repeated-failure threshold, so the selector sees them and self-corrects. The pre-run summary shows the active caps before you authorize.

The Tier-2 confirm is a *pause*, not a stop: the run resumes on confirm and ends only on Halt or decline.

## Findings and the dedicated report

After each executed step the LLM distills at most one structured finding from the raw output (ADR 0005, `src/autopilot/findings.py`), with severity, target, and an evidence citation. The finding is emitted **only if** the cited evidence quote actually appears in that command's output: the **cite-or-omit** rule. A claim the raw output cannot back is dropped, and every finding carries the command that produced it, so it traces straight to an audit-trail entry.

Findings persist tagged `source='autopilot'` and the run id, which keeps them out of your curated OSINT and executive reports. They render in their **own** Autonomous Pentest Report, opened from the "Open Autonomous Pentest Report" link when a run finishes. An integrity check (`verify_run_findings`) can flag any persisted finding that lacks an evidence citation, so a "trust-me" finding can gate a report.

## Autonomy tier caps by engagement type

The engagement's `engagement_type` is a safety control, not just a label (ADR 0006):

- **`vuln_assessment`: Tier 1 only.** The run walks recon, fingerprint, vuln scan, content discovery, CMS enum and then stops. It never proposes the Tier-2 exploitation stage, even if you would confirm it. This matches assessment intent.
- **`pentest` / `red_team`: may reach Tier 2.** The exploitation stage is available, still gated by the per-step confirm.

An engagement with no `engagement_type` defaults to `pentest`; an engagement with no `tools` list is treated as "all registered tools enabled" (never silently run nothing). The step selector is also grounded in the engagement brief, per-engagement `memory.md`, and `parser_context.md`, so autonomous steps reflect your objectives and prior recon.

> _Screenshot pending: the Autopilot console after enabling the flag: pre-run summary, the oath field, and a streaming run log with a Tier-2 pause._

## Tips & gotchas

- The tab is hidden until you set `localStorage 'redteam.showAutopilot' = '1'` and reload. It is per-browser.
- You cannot start a run until the methodology is approved *and* the target is in scope. Both gates are shown right in the console.
- The authorization oath is the fixed phrase `Hannibal ad portas`, not the target host. Scope decides the target; the oath only confirms intent.
- A `vuln_assessment` engagement can never be steered into exploitation; even a confirm won't do it. Use `pentest`/`red_team` if you need the Tier-2 stage.
- Runs are process-local and ephemeral: a server restart drops in-flight runs. This is expected for an operator-driven engine.
- A long, quiet step (a slow `nmap -sC` or `ffuf`) is not frozen: the console shows a liveness clock, and the executor still hard-kills a command at its per-command timeout.

---
**Related:** [15. Authorization & safety](15-authorization-and-safety.md), [06. Hannibal Chat](06-hannibal-chat.md), [20. Architecture](20-architecture.md)
