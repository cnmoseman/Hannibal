"""Active-recon funnel: staged, stealth-governed narrowing of the passive surface.

Slice 1 (this package so far): the pure state machine (`model`) and the traffic
governor (`governor`). Stage runners, persistence, API and the dashboard UI arrive in
later slices and build on these.
"""
from src.osint.active_funnel.governor import (
    PROFILES, StealthGovernor, StealthProfile, estimate_seconds, get_profile,
    plan_wait, to_tool_flags,
)
from src.osint.active_funnel.model import (
    Funnel, LOUD_STAGES, Node, NodeType, STAGE_ORDER, Stage, liveness_verdict,
    next_stage, resolve_verdict, select_verdict,
)

__all__ = [
    "Funnel", "Node", "NodeType", "Stage", "STAGE_ORDER", "LOUD_STAGES",
    "next_stage", "resolve_verdict", "liveness_verdict", "select_verdict",
    "StealthProfile", "StealthGovernor", "PROFILES", "get_profile",
    "plan_wait", "estimate_seconds", "to_tool_flags",
]
