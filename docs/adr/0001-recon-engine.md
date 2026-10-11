# ADR 0001 — Recon Engine (ADRs R1–R7)

Status: **Accepted** · 2026-10-11 · Supersedes nothing · Context: `docs/prd/recon-engine.md`

A single cohesive decision set for the recon-scoped autonomous engine. Recorded together
because they constrain one feature; split into per-decision files if any one is later revised.

## R1 — Funnel-centric + generalize, don't fork

Build the orchestrator on the promoted `active_funnel` path. **Generalize** the existing
autopilot run/driver/WS/gate/finding plumbing into a shared recon-focused core — not a fork of
the offensive `loop.py`, not parallel tables. Stay clear of `SHOW_OFFENSIVE` code.

**Why:** the autopilot engine already solved run records, WS streaming, the gate chokepoint and
cite-or-omit findings; a fork would duplicate and drift. The Surus reuse (`start_surus_run`) is
the precedent — same engine, different methodology + agent tag.

## R2 — Passive / active two-phase safety model

Passive OSINT sends **zero** target traffic → no scope gate (external-API budget is the only
cost). Active funnel sends packets → full hard-gate regime + StealthGovernor footprint budget.

**Why:** the real risk boundary is "does a packet reach the target", not "is this autonomous".
Gating passive like active would add friction with no safety gain.

## R3 — Graded-autonomy dial mapped to pause seams

Three levels — `approve-each`, `approve-per-phase`, `auto-within-scope` — each mapping to
explicit pause seams (see the PRD table). Passive always auto; active behaviour varies by level.

## R4 — Scored auto-select within a budget cap at SELECT

Under `auto-within-scope`, promote up to **top-N hosts by funnel score (default N = 10)** into
active scanning; the rest go to the operator. Deterministic funnel score first, optional gated
LLM tie-break. Above the cap → operator.

**Why:** top-N by the existing deterministic score is operator-legible and bounds footprint
without a new budgeting model.

## R5 — Typed oath retained + always-pause scope expansion

Keep the typed-oath pre-run gate ("Hannibal ad portas") for the **whole run** (passive
included — it authorizes the run, not the target traffic). Scope expansion (new adjacent
domains/ASNs from crt.sh/ASN) **always pauses** for operator approval; reuse the existing
scope-pause primitive. No silent scope widening.

## R6 — Stop / budget model (footprint vs API-quota)

Stop conditions: time cap, host cap, StealthGovernor footprint cap (active path), external-API
budget (passive path), consecutive-failure threshold. Halt kills the in-flight probe via the
autopilot cancellable-task pattern.

## R7 — Cite-or-omit findings + recon report + generalized run record

Recon findings follow cite-or-omit (evidence must appear in real output). Recon report
auto-emitted at run end, tagged `source=recon_run` + `run_id`. Generalize `autopilot_runs`
into a shared run record via a `kind` column (default `autopilot`; recon writes `recon`) — one
table, a recon view — not a parallel table.
