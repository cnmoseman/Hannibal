"""Per-install engagement templates (saved scope/config presets).

Moved off browser localStorage to HC-local server-side storage — a JSON file under the data
dir — so a saved template survives a browser-cache clear and is durable per operator box
(audit U7, option A). Install-global (not per-engagement); the frontend still owns pins /
ordering / archived locally, since those are per-browser view state, not portable presets.

The store is a small JSON list written atomically (tmp + replace), guarded by a generous
count/size cap so a pathological payload can't grow it without bound. This is a QOL store, not
a database — no schema, no migrations.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/templates", tags=["templates"])

_STORE = Path("data") / "engagement_templates.json"
_MAX_TEMPLATES = 200            # generous cap for a hand-curated preset list
_MAX_BYTES = 1 * 1024 * 1024    # 1 MB total — guards a pathological payload


class EngTemplate(BaseModel):
    """Mirrors the frontend EngTemplate (engagementMeta.ts)."""
    id: str = Field(..., max_length=128)
    name: str = Field(..., max_length=200)
    engagement_type: str = Field(..., max_length=64)
    brief: Optional[str] = Field(default=None, max_length=20_000)
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)
    phase: str = Field(default="recon", max_length=64)
    tools: list[str] = Field(default_factory=list)
    auto_config: Optional[dict] = None


def _read() -> list[dict]:
    if not _STORE.exists():
        return []
    try:
        data = json.loads(_STORE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    return data if isinstance(data, list) else []


def _write(items: list[dict]) -> None:
    _STORE.parent.mkdir(parents=True, exist_ok=True)
    tmp = _STORE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(items, indent=2), encoding="utf-8")
    tmp.replace(_STORE)   # atomic: readers never see a half-written file


@router.get("", response_model=list[EngTemplate])
def get_templates() -> list[EngTemplate]:
    """The saved templates, or an empty list on first run / unreadable store. Each row is
    validated here and a schema-invalid one (e.g. a hand-edited file) is SKIPPED rather than
    500-ing the whole read — honoring the graceful-degradation contract end to end."""
    out: list[EngTemplate] = []
    for item in _read():
        try:
            out.append(EngTemplate(**item))
        except Exception:
            continue
    return out


@router.put("", response_model=list[EngTemplate])
def put_templates(templates: list[EngTemplate]) -> list[dict]:
    """Replace the whole template list (the client sends the full set after each add/remove)."""
    if len(templates) > _MAX_TEMPLATES:
        raise HTTPException(status_code=413, detail=f"too many templates (max {_MAX_TEMPLATES})")
    items = [t.model_dump(exclude_none=True) for t in templates]
    if len(json.dumps(items).encode("utf-8")) > _MAX_BYTES:
        raise HTTPException(status_code=413, detail="templates payload too large")
    _write(items)
    return items
