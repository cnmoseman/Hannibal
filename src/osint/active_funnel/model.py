"""Active-recon funnel — the surface (nodes) flowing through staged elimination.

Passive discovery hands off a cohort of hosts + resolved IPs; each Stage narrows it.
Objective stages auto-eliminate (dead DNS, no web service); the judgment stage lets the
operator threshold-or-pick who advances to the loud stages. Eliminated nodes are never
deleted — they move to a bucket tagged with the stage + reason and can be re-included.

Pure and serializable: no network/DB here, so the whole funnel is unit-testable. The
stage RUNNERS (which call the real probers) and persistence live in later slices; this
module owns the state machine and the pass/eliminate criteria only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Stage(str, Enum):
    """Ordered funnel stages. A node's `stage` is the furthest one it has PASSED."""
    SEED = "seed"                # cohort as handed off by passive
    RESOLVE = "resolve"          # objective: DNS resolves
    LIVENESS = "liveness"        # objective: answers on http/https
    VISUAL = "visual"            # enrich: screenshot (operator may drop parked)
    FINGERPRINT = "fingerprint"  # enrich: tls / headers / waf / login-panel / score
    SELECT = "select"            # judgment: hand-pick targets — the funnel's terminal stage
    # RETIRED loud cohort stages. The per-host Scan panel replaced batch nmap/nuclei, so the
    # funnel now ends at SELECT. These enum members are kept ONLY so funnels persisted before
    # the change still deserialize; `pipeline_stage()` clamps any such node back to SELECT on load.
    DEEP = "deep"                # retired — was loud cohort nuclei / paths
    PORTS = "ports"              # retired — was loud cohort nmap -sV


# Canonical pipeline order; index drives "next stage" and funnel-rail layout. Ends at SELECT —
# loud scanning is now per-host in the Scan panel, not a cohort stage.
STAGE_ORDER: list[Stage] = [
    Stage.SEED, Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL,
    Stage.FINGERPRINT, Stage.SELECT,
]

# No cohort stage touches the target loudly anymore (the per-host Scan panel does, gated at run).
LOUD_STAGES: frozenset[Stage] = frozenset()

# The retired stages that must be folded back onto the live pipeline when old data is loaded.
_RETIRED_STAGES: frozenset[Stage] = frozenset({Stage.DEEP, Stage.PORTS})


def pipeline_stage(stage: Optional[Stage]) -> Optional[Stage]:
    """Clamp a persisted stage onto the current pipeline: a node saved at the retired DEEP/PORTS
    stages is folded back to SELECT (the terminal stage) so all STAGE_ORDER index math holds."""
    if stage in _RETIRED_STAGES:
        return Stage.SELECT
    return stage


def next_stage(stage: Stage) -> Optional[Stage]:
    """The stage after `stage`, or None if it's the last one."""
    stage = pipeline_stage(stage)
    if stage not in STAGE_ORDER:
        return None
    i = STAGE_ORDER.index(stage)
    return STAGE_ORDER[i + 1] if i + 1 < len(STAGE_ORDER) else None


class NodeType(str, Enum):
    HOST = "host"
    IP = "ip"


@dataclass
class Node:
    """One host or IP in the funnel, plus whatever each stage has learned about it."""
    value: str                                    # hostname or IP (lowercased host)
    ntype: NodeType
    stage: Stage = Stage.SEED                      # furthest stage PASSED
    selected: bool = False                         # operator-promoted to loud stages
    eliminated_stage: Optional[Stage] = None       # where it dropped out (None = alive)
    eliminated_reason: str = ""
    data: dict[str, Any] = field(default_factory=dict)  # per-stage enrichment blobs

    @property
    def alive(self) -> bool:
        """Still in the running (not eliminated)."""
        return self.eliminated_stage is None

    def advance_to(self, stage: Stage) -> None:
        """Record that this node passed `stage` (only ever moves forward)."""
        if STAGE_ORDER.index(stage) > STAGE_ORDER.index(self.stage):
            self.stage = stage

    def eliminate(self, stage: Stage, reason: str) -> None:
        self.eliminated_stage = stage
        self.eliminated_reason = reason

    def reinstate(self) -> None:
        """Pull a node back out of the eliminated bucket (operator override)."""
        self.eliminated_stage = None
        self.eliminated_reason = ""

    def apply_overrides(self) -> None:
        """Re-assert the operator's manual field edits (stored in data['overrides']) over
        whatever a probe wrote, so inline edits to scheme/status/title/server/tech survive a
        stage re-run. Stage runners call this right after writing probe data."""
        ov = self.data.get("overrides") or {}
        for k in OVERRIDE_FIELDS:
            if k in ov:
                self.data[k] = ov[k]


# Fields the operator can inline-edit; re-asserted over any (re-)probe so edits persist.
OVERRIDE_FIELDS: tuple[str, ...] = ("scheme", "http_status", "title", "server", "technologies")


# ── pass / eliminate criteria (pure predicates → (passed, reason)) ─────────────
# Each takes the raw result a stage runner gathered and decides the node's fate.
# reason is "" when passed, else the human-readable elimination reason.

def resolve_verdict(resolved_ips: list[str]) -> tuple[bool, str]:
    """Resolve stage: a host must resolve to at least one address."""
    return (True, "") if resolved_ips else (False, "no DNS resolution")


def liveness_verdict(http_status: Optional[int]) -> tuple[bool, str]:
    """Liveness stage: a node must answer on http/https with any status code."""
    return (True, "") if http_status is not None else (False, "no HTTP/S response")


def select_verdict(hand_selected: bool) -> tuple[bool, str]:
    """Select stage: advance ONLY the hosts the operator hand-picked; everyone else is
    eliminated. The EASM priority score is informational (it ranks the table) — it no
    longer auto-promotes, so there is no score cutoff to configure."""
    return (True, "") if hand_selected else (False, "not selected")


# ── the surface (all nodes for an engagement) ─────────────────────────────────

@dataclass
class Funnel:
    """The full working set for one engagement's active run."""
    engagement_id: str
    nodes: dict[str, Node] = field(default_factory=dict)   # keyed by node value
    stealth_profile: str = "polite"
    score_threshold: float = 60.0
    total_requests: int = 0    # cumulative footprint meter across all stage runs
    total_blocks: int = 0      # cumulative 403/429/WAF pushbacks seen

    # -- population --------------------------------------------------------------
    def seed(self, hosts: list[str], ips: list[str]) -> int:
        """Add hosts + IPs from passive discovery. De-dupes on value; returns how many
        NEW nodes were added (re-seeding an existing engagement won't duplicate)."""
        added = 0
        for h in hosts:
            v = (h or "").strip().lower()
            if v and v not in self.nodes:
                self.nodes[v] = Node(v, NodeType.HOST)
                added += 1
        for ip in ips:
            v = (ip or "").strip()
            if v and v not in self.nodes:
                self.nodes[v] = Node(v, NodeType.IP)
                added += 1
        return added

    # -- views -------------------------------------------------------------------
    def alive_nodes(self) -> list[Node]:
        return [n for n in self.nodes.values() if n.alive]

    def eliminated_nodes(self) -> list[Node]:
        return [n for n in self.nodes.values() if not n.alive]

    def ready_for(self, stage: Stage) -> list[Node]:
        """Alive nodes whose furthest-passed stage is exactly the one before `stage`
        — i.e. the set a click of 'next step' into `stage` should process."""
        prev = STAGE_ORDER[STAGE_ORDER.index(stage) - 1]
        return [n for n in self.alive_nodes() if n.stage == prev]

    def reached(self, stage: Stage) -> list[Node]:
        """Alive nodes that have already reached `stage` (at it or past it) — used to refresh
        an enrich stage (visual/fingerprint) in place. See rerun_cohort() for the FULL re-run
        of an eliminating stage, which also pulls its previously-dropped hosts back in."""
        idx = STAGE_ORDER.index(stage)
        return [n for n in self.alive_nodes() if STAGE_ORDER.index(n.stage) >= idx]

    def eliminated_at(self, stage: Stage) -> list[Node]:
        """Nodes this stage previously dropped — the ones a full re-run reinstates and re-probes
        so an improved probe (e.g. browser-TLS) can rescue a false-negative."""
        return [n for n in self.nodes.values() if n.eliminated_stage == stage]

    def rerun_cohort(self, stage: Stage) -> list[Node]:
        """Full re-run cohort for `stage`: EVERY alive host that passed the previous stage,
        INCLUDING the ones `stage` itself eliminated — reinstated here so they get a fresh
        verdict (Option A). Hosts that already advanced past `stage` are included too (re-probed),
        but the stage runner must not drop them on a re-run — only hosts still sitting at the
        previous stage are eligible for (re-)elimination. Reinstating is a no-op when nothing was
        eliminated at `stage`, so this is safe for enrich stages as well."""
        for n in self.eliminated_at(stage):
            n.reinstate()
        prev = STAGE_ORDER[STAGE_ORDER.index(stage) - 1]
        return self.reached(prev)

    def counts(self) -> dict[str, int]:
        """Alive-node count that has reached each stage — drives the funnel rail.
        A node counts for its own stage and every earlier one (it passed through)."""
        out = {s.value: 0 for s in STAGE_ORDER}
        for n in self.alive_nodes():
            reached = STAGE_ORDER.index(n.stage)
            for s in STAGE_ORDER[: reached + 1]:
                out[s.value] += 1
        return out

    def eliminated_summary(self) -> dict[str, int]:
        """Count of eliminated nodes grouped by the stage that dropped them."""
        out: dict[str, int] = {}
        for n in self.eliminated_nodes():
            key = (n.eliminated_stage or Stage.SEED).value
            out[key] = out.get(key, 0) + 1
        return out
