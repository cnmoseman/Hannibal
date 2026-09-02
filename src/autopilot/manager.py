"""In-memory registry of active L3 autopilot runs.

`start_run` instantiates a pure `AutopilotRun` wired to the live provider/LLM adapters and
stores it under a run id. The driving loop + streaming attach to the run later (Slice 6).
Runs are process-local and ephemeral — a restart drops them, which is fine for an
operator-driven engine.
"""
from __future__ import annotations

import threading
from typing import Optional

from src.autopilot.chaining import make_chain_step
from src.autopilot.findings import create_run_record
from src.autopilot.loop import AutopilotRun
from src.autopilot.runner import (
    _AUTOPILOT_AGENT,
    build_run_config,
    make_llm_batch_selector,
    make_llm_selector,
    make_provider_execute,
)


class RunManager:
    def __init__(self) -> None:
        self._runs: dict[str, AutopilotRun] = {}
        self._lock = threading.RLock()

    def start_run(
        self,
        engagement_id: str,
        scope_json: dict,
        *,
        step_cap: int = 20,
        time_cap_secs: float = 1800.0,
        target: Optional[str] = None,
        methodology: str = "",
        agent_name: str = _AUTOPILOT_AGENT,
    ) -> tuple[str, AutopilotRun]:
        # `target` + `methodology` let Surus reuse this engine: run against the operator-chosen
        # in-scope host, with the selector grounded on a methodology skill (adaptive-by-guide).
        # `agent_name` tags this run's audited commands (default `autopilot`; `surus` for Surus).
        cfg = build_run_config(engagement_id, scope_json, step_cap=step_cap,
                               time_cap_secs=time_cap_secs, target=target)
        # Deterministic I/O-typed chainer (W4) — a cheaper first-try selector, gated on the config
        # kill-switch. When off, chain=None and every step goes to the LLM selector as before.
        chain = make_chain_step(scope_json) if cfg.deterministic_chaining else None
        run = AutopilotRun(
            cfg,
            select_step=make_llm_selector(engagement_id, scope_json, methodology=methodology),
            select_batch=make_llm_batch_selector(engagement_id, scope_json, methodology=methodology),
            chain=chain,
            execute=make_provider_execute(engagement_id, scope_json, agent_name=agent_name),
        )
        # Persist the run record up front so findings recorded during driving link to it,
        # and the dedicated report exists even for an in-progress run.
        run_id = create_run_record(
            engagement_id, target=cfg.target, engagement_type=cfg.engagement_type,
            step_cap=step_cap, time_cap_secs=time_cap_secs,
        )
        with self._lock:
            self._runs[run_id] = run
        return run_id, run

    def get(self, run_id: str) -> Optional[AutopilotRun]:
        with self._lock:
            return self._runs.get(run_id)

    def remove(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)


# Process-wide singleton.
manager = RunManager()


# Map each Surus mode to the methodology skill that grounds the AI selector for it.
_SURUS_MODE_SKILL = {
    "webapp": "surus-webapp-methodology",
    "vuln": "surus-webapp-methodology",   # same guide; the prompt's stage flow scopes the scan
}


def start_surus_run(engagement_id: str, target: str, mode: str = "webapp") -> tuple[str, AutopilotRun]:
    """Start an AI-driven Surus run: reuse the L3 autonomous engine against the operator-chosen
    in-scope `target`, with the step selector grounded on the Surus methodology skill so it
    adapts by a documented playbook rather than a fixed chain. Scope + Tier-2 confirm gates are
    inherited from the engine unchanged."""
    import json
    from src.database import get_conn
    from src.autopilot.runner import load_methodology_skill

    with get_conn() as c:
        row = c.execute("SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    scope_json = json.loads(row["scope_json"]) if row and row["scope_json"] else {}
    methodology = load_methodology_skill(_SURUS_MODE_SKILL.get(mode, "surus-webapp-methodology"))
    # Tag this run's commands as `surus` in the audit trail so the Surus report's Commands-Run
    # section (which matches agent_name LIKE 'surus%') captures an AI-driven Surus pass.
    return manager.start_run(engagement_id, scope_json, target=target,
                             methodology=methodology, agent_name="surus")
