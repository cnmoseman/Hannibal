"""Skills index endpoints — search, fetch, and browse by tool/tactic."""
from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from src.skills import registry as skill_registry

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/skills", tags=["skills"])


class SkillEntry(BaseModel):
    id: str
    name: str
    path: str
    summary: str
    attack_techniques: list[str]
    attack_tactics: list[str]
    keywords: list[str]
    tools: list[str]
    difficulty: str
    perspective: str = "reference"
    role: str = "operational"


class SkillDetail(SkillEntry):
    content: Optional[str] = None


class ToolEntry(BaseModel):
    id: str
    name: str
    type: str
    associated_skills: list[str]


def _to_entry(d: dict) -> dict:
    return {
        "id": d.get("id", ""),
        "name": d.get("name", ""),
        "path": d.get("path", ""),
        "summary": d.get("summary", ""),
        "attack_techniques": d.get("attack_techniques", []),
        "attack_tactics": d.get("attack_tactics", []),
        "keywords": d.get("keywords", []),
        "tools": d.get("tools", []),
        "difficulty": d.get("difficulty", "intermediate"),
        "perspective": d.get("perspective", "reference"),
        "role": d.get("role", "operational"),
    }


@router.get("/summary")
async def get_summary():
    return skill_registry.summary()


@router.get("/", response_model=list[SkillEntry])
async def search_skills(
    q: Optional[str] = Query(None, description="Free-text query"),
    tactic: Optional[str] = Query(None, description="ATT&CK tactic name"),
    technique: Optional[str] = Query(None, description="ATT&CK technique ID"),
    tool: Optional[str] = Query(None, description="Tool ID"),
    limit: int = Query(20, ge=1, le=200),
):
    """Search skills. Filters compose: q ranks; tactic/technique/tool narrow."""
    if q:
        results = skill_registry.search(q, limit=limit)
    else:
        results = skill_registry.list_all()

    if tactic:
        tn = tactic.lower()
        results = [s for s in results
                   if any(t.lower() == tn for t in s.get("attack_tactics", []))]
    if technique:
        tu = technique.upper()
        results = [s for s in results
                   if tu in (t.upper() for t in s.get("attack_techniques", []))]
    if tool:
        results = [s for s in results if tool in s.get("tools", [])]

    if not q:
        results = sorted(results, key=lambda s: s.get("id", ""))[:limit]

    return [_to_entry(s) for s in results]


@router.get("/tools", response_model=list[ToolEntry])
async def list_tools():
    return sorted(skill_registry.list_tools(), key=lambda t: t.get("id", ""))


@router.get("/by-tool/{tool_id}", response_model=list[SkillEntry])
async def skills_by_tool(tool_id: str):
    return [_to_entry(s) for s in skill_registry.get_skills_by_tool(tool_id)]


@router.get("/{skill_id}", response_model=SkillDetail)
async def get_skill(skill_id: str, include_content: bool = Query(True)):
    s = skill_registry.get_skill(skill_id)
    if not s:
        raise HTTPException(status_code=404, detail=f"Skill '{skill_id}' not found")
    entry = _to_entry(s)
    entry["content"] = skill_registry.load_skill_content(skill_id) if include_content else None
    return entry
