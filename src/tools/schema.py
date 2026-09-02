"""Pydantic schema for tool definition YAML files."""
from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field, field_validator


class Invocation(BaseModel):
    description: str
    template: str  # e.g. "nmap -sV -p {ports} {target}"
    example: Optional[str] = None


class ToolDefinition(BaseModel):
    name: str = Field(..., min_length=1)
    purpose: str = Field(..., min_length=1)
    binary: str = Field(..., description="Executable name on PATH")
    install: Optional[str] = Field(
        default=None,
        description="Copy-paste install command / hint the doctor shows when the tool is "
                    "missing (e.g. 'sudo apt install dradis' or a git-clone one-liner). "
                    "When unset the doctor falls back to a generic 'apt install <binary>' hint, "
                    "which is wrong for non-apt tools — set this for anything not in the repos.",
    )
    invocations: list[Invocation] = Field(default_factory=list)
    output_parsing: Optional[str] = None
    attack_technique_ids: list[str] = Field(default_factory=list)
    notes: Optional[str] = None
    platform: str = Field(
        default="linux",
        description="Supported platforms: linux | kali | windows | cross-platform",
    )
    runnable: bool = Field(
        default=True,
        description="False = reference-only: discussable by the assistant but never "
                    "executable here (no Run button; the executor blocks it).",
    )
    gui: bool = Field(
        default=False,
        description="True = graphical desktop app (e.g. burpsuite). The executor "
                    "launches it detached and returns at once instead of streaming "
                    "output, so opening it never blocks the pipeline. Such a tool "
                    "should have a single 'open the app' invocation.",
    )
    stage: Optional[str] = Field(
        default=None,
        description="L3 autopilot playbook stage this tool belongs to: recon | "
                    "fingerprint | vuln_scan | content_discovery | cms_enum | exploit. "
                    "None = not part of the autonomous web-app playbook.",
    )
    tier: int = Field(
        default=2,
        description="L3 autopilot safety tier. 1 = passive, runs unattended. "
                    "2 = active/exploitation, pauses for operator confirm. Defaults to 2 "
                    "(confirm) so an unclassified tool is never run unattended.",
    )
    # ── deterministic I/O-typed chaining (autopilot W4) ────────────────────────
    # Optional type annotation that lets the autopilot chain one tool's typed output into the
    # next obvious tool WITHOUT an LLM call. All default empty, so a tool with no chain_template
    # is never a deterministic chain target and always falls through to the LLM selector.
    produces: list[str] = Field(
        default_factory=list,
        description="Typed output kinds this tool emits, drained from its stdout by "
                    "src/autopilot/typed_output.py (e.g. ['open_ports','http_urls']). Feeds the "
                    "chainer's fact store after a successful run.",
    )
    consumes: list[str] = Field(
        default_factory=list,
        description="Typed input kinds that make this tool an obvious next step when present in "
                    "the run's facts (e.g. whatweb consumes ['http_urls']). Used only to select a "
                    "deterministic chain target; never bypasses the tier/scope gates.",
    )
    chain_template: Optional[str] = Field(
        default=None,
        description="The single canonical invocation the chainer builds when this tool is the "
                    "unambiguous next step. Placeholders are limited to the fillable set "
                    "{target},{url},{ports},{domain},{wordlist} and are filled ONLY from strictly "
                    "validated tokens / scope, never from raw tool output. None => never chained.",
    )

    @field_validator("tier")
    @classmethod
    def tier_in_range(cls, v: int) -> int:
        if v not in (1, 2):
            raise ValueError("tier must be 1 (passive/auto) or 2 (active/confirm)")
        return v

    @field_validator("attack_technique_ids", mode="before")
    @classmethod
    def coerce_ids_to_list(cls, v):
        if v is None:
            return []
        if isinstance(v, str):
            return [v]
        return v

    @field_validator("name")
    @classmethod
    def name_no_spaces(cls, v: str) -> str:
        if " " in v.strip():
            raise ValueError("Tool name must not contain spaces")
        return v.strip()
