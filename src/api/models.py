"""Pydantic request/response models for the API."""
from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class ScopeModel(BaseModel):
    cidrs: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    time_window: Optional[dict] = None
    tools: Optional[list[str]] = None
    engagement_type: Optional[str] = None
    engagement_brief: Optional[str] = None
    auto_config: Optional[dict] = None        # credentials, wordlist paths, login_url/ad_domain/ports/authenticated
    phishing: Optional[dict] = None           # authorized phishing campaigns (pentest/red_team only) — see safeguards.phishing_gate


class CreateEngagementRequest(BaseModel):
    name: str
    description: Optional[str] = None
    scope: ScopeModel
    current_phase: str = "osint"              # osint | scanning | exploiting | report
    engagement_type: str = "pentest"          # red_team | pentest | vuln_assessment
    engagement_brief: Optional[str] = None    # operator-provided context/objectives


class UpdateEngagementRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    scope: Optional[ScopeModel] = None
    current_phase: Optional[str] = None
    status: Optional[str] = None
    # Optimistic-concurrency token: the `updated_at` the client last read. When supplied and it no
    # longer matches the stored row (a concurrent writer — e.g. the ASN scope-expander — advanced
    # it), the PATCH is rejected with 409 so the client reloads and reapplies onto current state
    # instead of silently clobbering that change. Omitted => last-writer-wins (back-compat).
    expected_updated_at: Optional[str] = None


class EngagementResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    scope: dict
    status: str
    current_phase: Optional[str]
    created_at: str
    updated_at: str


class ChatRequest(BaseModel):
    message: str
    engagement_id: str


class AuditEntry(BaseModel):
    id: int
    engagement_id: str
    event_type: str
    agent_name: Optional[str]
    command: Optional[str]
    target: Optional[str]
    output: Optional[str]
    exit_code: Optional[int]
    source_ip: Optional[str] = None
    timestamp: str
