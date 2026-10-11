# PRD — Recon Engine (Autonomous Recon)

Status: **Phase-0 LOCKED** · Authored 2026-10-11 · Owner: Hannibal

## Context

The offensive L3 autopilot engine (`src/autopilot/*`) exists end-to-end but is **frozen**
behind `SHOW_OFFENSIVE` per the 2026-10-02 recon-only pivot. Rather than unfreeze it, we
build a **recon-scoped** autonomous engine that drives the existing active-recon funnel and
passive-OSINT paths, and **generalizes** (does not fork) the autopilot run/driver/WS/gate/
finding plumbing into a shared, recon-focused core.

Verified current state this is built on:
- Execution-provider seam — DONE (`src/execution/`).
- Active funnel — DONE (`src/osint/active_funnel/`; stages `SEED → RESOLVE → LIVENESS →
  VISUAL → FINGERPRINT → SELECT`, `StealthGovernor`).
- Hard gates — DONE (`src/safeguards/executor.py` chokepoint + `scope_gate` / `command_lint`
  / chaining-containment, unattended fail-safe, caps, halt, dry-run).
- Missing = the autonomy dial, an end-to-end driver, StealthGovernor on the autonomous path,
  and a recon run record / report.

## Central safety axis — passive vs active

- **Passive OSINT never touches the target.** Sources: crt.sh, theHarvester, SEC/EDGAR, ARIN,
  breach data, reverse-WHOIS. The only risk is external-API budget. Because there is **no
  target traffic, there is no scope gate on passive.**
- **Active recon = the funnel.** `RESOLVE / LIVENESS / VISUAL / FINGERPRINT` + per-host scan
  send packets to the target, so they run under the full hard-gate regime **and** the
  StealthGovernor footprint budget.
- The typed-oath pre-run gate ("Hannibal ad portas") is still required for the **whole run**,
  passive included — it authorizes the engagement run, independent of the scope gate.

## Stage model

```
passive_osint → (funnel) resolve → liveness → visual → fingerprint → SELECT → attribution → recon_report
```

Objective stages auto-advance on the funnel's existing pure verdicts. No loud/DEEP (retired).
Per-host scan stays operator-triggered unless explicitly opted in.

## Autonomy dial × pause seams

| Level | Passive OSINT | Active funnel stages | SELECT | Scope expansion |
|--|--|--|--|--|
| `approve-each` | auto (no target contact) | pause before each probe | operator picks | pause |
| `approve-per-phase` | auto | pause at each stage boundary | operator picks | pause |
| `auto-within-scope` | auto | auto within StealthGovernor budget | scored auto-select ≤ cap | pause |

Scope expansion is **always** a pause — new adjacent domains/ASNs (crt.sh/ASN) never widen
scope silently; reuse the existing scope-pause primitive.

**SELECT cap (auto-within-scope):** scored auto-select promotes up to **top-N hosts by funnel
score (default N = 10)**; the remainder go to the operator. Deterministic funnel score first,
optional gated LLM tie-break.

## Control / stop

- Typed-oath pre-run gate + scope/footprint preview.
- Stop / budget: time cap, host cap, StealthGovernor footprint cap (active), external-API
  budget (passive), consecutive-failure threshold.
- Halt kills the in-flight probe (reuse the autopilot cancellable-task pattern).

## Findings / report

- Cite-or-omit recon findings per step.
- Recon report auto-emitted at run end via `report_full` / `exec_report`, tagged
  `source=recon_run` + `run_id`.
- Generalize `autopilot_runs` into a shared run record (add a `kind` column — no parallel
  table) with a recon view.

## Phasing (one test-gated slice each)

- **P0** — this PRD + ADRs. *(Done — locked.)*
- **P1** — generalize run/driver/WS/gate plumbing into the shared recon-focused core +
  `recon_run` record + autonomy-dial setting (config/UI).
- **P2 (core)** — drive the active funnel end-to-end with StealthGovernor wired in; SELECT
  pause + scored auto-select; scope-expansion pause.
- **P3** — passive-OSINT seed phase (front) + attribution + auto recon report (back).
- **P4** — `ReconRunner` UI (preview → oath → live WS log w/ inline SELECT + authorize →
  report link); user live-verify.

## Decisions log

See `docs/adr/0001-recon-engine.md` (ADRs R1–R7).
