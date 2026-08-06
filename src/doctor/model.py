"""Pydantic models for Hannibal Doctor — the self-check / maintenance report.

Reused by the API route and (future) a CLI. Every check produces a `CheckResult`;
a run aggregates them into a `DoctorReport` with a rolled-up summary. Nothing here
performs IO — the models are pure data so they serialize straight into SSE frames
and JSON responses.
"""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Status(str, Enum):
    """Per-check outcome. Ordered by severity for aggregation: fail worst, skip inert."""
    ok = "ok"
    warn = "warn"
    fail = "fail"
    skip = "skip"


class CheckResult(BaseModel):
    """One diagnostic row. `fix` is an optional operator hint (a command / doc pointer);
    `meta` carries structured extras (binary name, resolved path, tool platform) for the UI."""
    id: str
    group: str
    label: str
    status: Status
    detail: str = ""
    fix: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


class DoctorReport(BaseModel):
    """A full diagnostic run. `summary` counts each status; `results` are the rows.
    `exit_code` is a strict helper (0 pass / 1 any-fail) for a CLI caller."""
    hannibal_version: str
    generated_at: str
    profile: str = "fast"
    summary: dict[str, int] = Field(default_factory=dict)
    results: list[CheckResult] = Field(default_factory=list)

    @property
    def exit_code(self) -> int:
        """0 when nothing failed, 1 when any check is FAIL. WARN/SKIP never fail the run."""
        return 1 if any(r.status == Status.fail for r in self.results) else 0

    @property
    def overall(self) -> str:
        """'pass' unless any FAIL row is present."""
        return "fail" if self.exit_code else "pass"

    @classmethod
    def build(cls, *, hannibal_version: str, generated_at: str, profile: str,
              results: list[CheckResult]) -> "DoctorReport":
        """Assemble a report and compute its summary counts in one place."""
        summary = summarize(results)
        return cls(hannibal_version=hannibal_version, generated_at=generated_at,
                   profile=profile, summary=summary, results=results)


def summarize(results: list[CheckResult]) -> dict[str, int]:
    """Aggregate {ok,warn,fail,skip,total} over a list of check results."""
    counts = {"ok": 0, "warn": 0, "fail": 0, "skip": 0}
    for r in results:
        counts[r.status.value] = counts.get(r.status.value, 0) + 1
    counts["total"] = len(results)
    return counts
