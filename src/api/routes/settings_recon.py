"""Recon Engine settings — GET/PATCH /api/settings/recon.

The default graded-autonomy dial level for a recon run + the SELECT top-N auto-promotion cap
(docs/prd/recon-engine.md, ADR R3/R4) and the run's stop/budget caps (ADR R6, src.recon.caps). A
bad dial value degrades to the safe default via the config model's normalizer, and every number is
clamped by the same clampers the config model uses — so no value written here can disable a cap.
The active funnel's hard gates and StealthGovernor are independent of these settings.

Mounted on the main settings router (src.api.routes.settings includes this router), so the paths
are exactly /api/settings/recon. The config accessors are read off that module at call time, which
keeps one config path + one write lock for every settings route.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter
from pydantic import BaseModel

from src.recon import caps as recon_caps
from src.recon.autonomy import clamp_select_top_n, normalize

router = APIRouter()

_RECON_CAP_CLAMPS = {
    "time_cap_secs": recon_caps.clamp_time_cap_secs,
    "max_hosts": recon_caps.clamp_max_hosts,
    "max_requests": recon_caps.clamp_max_requests,
    "max_consecutive_failures": recon_caps.clamp_max_consecutive_failures,
    "max_api_calls": recon_caps.clamp_max_api_calls,
}


class ReconSettings(BaseModel):
    autonomy: str
    select_top_n: int
    time_cap_secs: int
    max_hosts: int
    max_requests: int
    max_consecutive_failures: int
    max_api_calls: int


class ReconSettingsUpdate(BaseModel):
    autonomy: Optional[str] = None
    select_top_n: Optional[int] = None
    time_cap_secs: Optional[int] = None
    max_hosts: Optional[int] = None
    max_requests: Optional[int] = None
    max_consecutive_failures: Optional[int] = None
    max_api_calls: Optional[int] = None


@router.get("/recon", response_model=ReconSettings)
async def get_recon_settings() -> ReconSettings:
    from src.api.routes import settings as settings_mod
    rc = settings_mod.get_config().recon
    return ReconSettings(autonomy=rc.autonomy, select_top_n=rc.select_top_n,
                         **{key: getattr(rc, key) for key in _RECON_CAP_CLAMPS})


@router.patch("/recon", response_model=ReconSettings)
async def update_recon_settings(payload: ReconSettingsUpdate) -> ReconSettings:
    if all(getattr(payload, k) is None for k in payload.model_fields_set):
        return await get_recon_settings()   # nothing (or only nulls) sent — a no-op

    def _apply(raw: dict) -> None:
        # Guard a hand-edited non-mapping `recon:` scalar (dict(scalar) would raise a 500).
        existing = raw.get("recon")
        recon = dict(existing) if isinstance(existing, dict) else {}
        if payload.autonomy is not None:
            # Canonicalize on disk too (same normalizer the ReconConfig model uses on read, so
            # the two can't drift) — config.yaml never stores a garbage dial level.
            recon["autonomy"] = normalize(payload.autonomy).value
        if payload.select_top_n is not None:
            recon["select_top_n"] = clamp_select_top_n(payload.select_top_n)   # floor 1, ceiling MAX
        for key, clamp in _RECON_CAP_CLAMPS.items():
            value = getattr(payload, key)
            if value is not None:
                recon[key] = clamp(value)
        raw["recon"] = recon

    from src.api.routes import settings as settings_mod
    await settings_mod._patch_config(_apply)
    return await get_recon_settings()
