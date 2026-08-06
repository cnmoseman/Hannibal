"""Platform info endpoint."""
from __future__ import annotations

from fastapi import APIRouter
from src.platform import get_platform

router = APIRouter(prefix="/api", tags=["platform"])

_LABELS = {
    "kali_native": "Kali Linux",
    "linux_native": "Linux",
}


@router.get("/platform")
async def get_platform_info():
    p = get_platform()
    return {
        "platform": p,
        "is_native": True,
        "has_kali_wsl": None,
        "label": _LABELS.get(p, p),
    }
