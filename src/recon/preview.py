"""Scope / footprint preview for an ACTIVE recon run (PRD "Control / stop": the preview shown
before the typed oath).

Pure: `build_preview` only arranges facts it is handed — the scope verdict, the persisted funnel,
the configured dial and caps. It starts nothing, registers nothing and sends nothing; the route
that calls it (GET /api/recon/preview) only reads the database and the config.
"""
from __future__ import annotations

from src.osint.active_funnel.governor import STEALTHY_PROFILES, get_profile
from src.osint.active_funnel.model import Funnel, Stage
from src.recon.autonomy import normalize
from src.recon.caps import RunCaps

# The funnel stages an active run drives, in order, and whether each sends traffic.
_STAGES: tuple[tuple[Stage, bool, str], ...] = (
    (Stage.RESOLVE, True, "DNS resolution of each host (reverse lookup for IPs)"),
    (Stage.LIVENESS, True, "HTTP/HTTPS probe of each resolved host, after a web-port pre-filter"),
    (Stage.VISUAL, True, "Headless-browser screenshot of each live web host"),
    (Stage.FINGERPRINT, True, "TLS, header and technology fingerprint of each live host"),
    (Stage.SELECT, False, "Choose which hosts to promote — sends no traffic"),
)


def build_preview(*, target: str, in_scope: bool, funnel: Funnel, autonomy, select_top_n: int,
                  caps: RunCaps) -> dict:
    """The preview payload. `seeded_hosts` is the alive cohort already in the engagement's funnel —
    the hosts an active run would drive as-is; it is None when the funnel holds no alive host,
    because the run then seeds itself from passive OSINT first and the count isn't known yet."""
    profile = get_profile(funnel.stealth_profile)
    alive = sum(1 for n in funnel.nodes.values() if n.alive)
    stages = []
    for stage, sends, note in _STAGES:
        if stage is Stage.LIVENESS:
            note += (" (passive lookup on this profile)" if profile.name in STEALTHY_PROFILES
                     else " (nmap connect scan on this profile)")
        stages.append({"stage": stage.value, "sends_traffic": sends, "note": note})
    return {
        "target": target,
        "in_scope": in_scope,
        "autonomy": normalize(autonomy).value,
        "select_top_n": select_top_n,
        "seeded_hosts": alive if alive else None,
        "over_host_cap": alive > caps.max_hosts,
        "stages": stages,
        "stealth_profile": profile.name,
        "stealth": {"global_rpm": profile.global_rpm, "max_concurrency": profile.max_concurrency,
                    "per_host_gap": profile.per_host_gap},
        "caps": caps.to_dict(),
        # What the run counts against each budget (src.recon.caps), so the preview states the unit.
        "cap_units": {
            "time_cap_secs": "run time; time paused for approval is not counted",
            "max_requests": "governor-metered requests plus one per host in each batched pass "
                            "(liveness, fingerprint, visual)",
            "max_api_calls": "outbound requests and tool launches in the passive phase",
        },
    }
