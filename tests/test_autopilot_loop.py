"""Slice 2 — L3 autopilot loop controller (state machine).

Behavior under test via the public surface: an AutopilotRun advances a fixed staged
playbook, gating each step by scope + tier, pausing for Tier-2, and stopping on the
documented conditions (ADR 0003/0004/0006). The LLM step-selector, the executor, and the
clock are injected stubs; classify() and scope_gate are real.
"""
from __future__ import annotations

from src.autopilot.loop import allowed_stages, derive_target
from src.autopilot.classify import STAGES


def test_allowed_stages_vuln_assessment_excludes_exploit():
    stages = allowed_stages("vuln_assessment")
    assert "exploit" not in stages
    assert stages == list(STAGES[:-1])


def test_allowed_stages_pentest_and_red_team_include_exploit():
    assert allowed_stages("pentest") == list(STAGES)
    assert allowed_stages("red_team") == list(STAGES)


def test_allowed_stages_unknown_or_none_defaults_to_pentest():
    assert allowed_stages(None) == list(STAGES)
    assert allowed_stages("something_else") == list(STAGES)


def test_derive_target_prefers_domain_then_ip():
    assert derive_target({"domains": ["target.local"], "ips": ["10.0.0.1"]}) == "target.local"
    assert derive_target({"domains": [], "ips": ["10.0.0.1"]}) == "10.0.0.1"
    assert derive_target({}) is None


# ---- controller state machine -------------------------------------------------
from src.autopilot.loop import AutopilotRun, RunConfig, RunStatus
from src.tools.schema import ToolDefinition

SCOPE = {"domains": ["target.local"], "ips": [], "cidrs": [], "time_window": None}
_NO_LINT = lambda c: []  # isolate state-machine tests from real lint config


def _tool(name, stage, tier):
    return ToolDefinition(name=name, purpose="t", binary=name, stage=stage, tier=tier)


class _Exec:
    """Stub executor recording calls; configurable exit code."""
    def __init__(self, exit_code=0):
        self.calls = []
        self._exit_code = exit_code

    def __call__(self, command):
        self.calls.append(command)
        return type("R", (), {"exit_code": self._exit_code, "stdout": "out"})()


def _scripted_selector(script):
    """script: {stage: [cmd, cmd, ...]}. Pops per stage; None when exhausted.
    Records which stages it was asked about."""
    asked = []

    def select(stage, allowed_tools, context):
        asked.append(stage)
        q = script.get(stage, [])
        return q.pop(0) if q else None

    select.asked = asked
    return select


def _run(scope=SCOPE, *, select_step, execute, now=lambda: 0.0, lint=_NO_LINT,
         tools, chain=None, select_batch=None, **cfg):
    # Copy scope (incl. its lists) so a run that authorizes a host in-place can't leak
    # into the shared module-level SCOPE and pollute another test.
    scope = {**scope, "domains": list(scope.get("domains", [])),
             "ips": list(scope.get("ips", [])), "cidrs": list(scope.get("cidrs", []))}
    return AutopilotRun(
        RunConfig(engagement_id="e", target="target.local", scope_json=scope, **cfg),
        select_step=select_step, execute=execute, now=now, lint=lint, tools=tools,
        chain=chain, select_batch=select_batch,
    )


async def _drive(run, max_iters=50):
    """Call step() until terminal or paused; return collected events."""
    events = []
    for _ in range(max_iters):
        if run.status == RunStatus.PAUSED_CONFIRM:
            break
        ev = await run.step()
        events.append(ev)
        if ev.kind == "noop":
            break
        if run.status in (RunStatus.DONE, RunStatus.HALTED, RunStatus.ERROR,
                          RunStatus.BLOCKED, RunStatus.PAUSED_CONFIRM):
            break
    return events


async def test_tier1_step_executes_then_run_completes():
    ex = _Exec()
    sel = _scripted_selector({"fingerprint": ["whatweb http://target.local"]})
    run = _run(select_step=sel, execute=ex, tools=[_tool("whatweb", "fingerprint", 1)])
    await _drive(run)
    assert ex.calls == ["whatweb http://target.local"]
    assert run.step_count == 1
    assert run.status == RunStatus.DONE
    assert run.stop_reason == "stages_done"


async def test_tier2_pauses_without_executing_then_confirm_runs_it():
    ex = _Exec()
    cmd = "sqlmap -u http://target.local/p?id=1 --batch"
    sel = _scripted_selector({"exploit": [cmd]})
    run = _run(select_step=sel, execute=ex, engagement_type="pentest",
               tools=[_tool("sqlmap", "exploit", 2)])
    await _drive(run)
    assert run.status == RunStatus.PAUSED_CONFIRM
    assert ex.calls == []  # nothing ran while paused
    ev = await run.confirm()
    assert ev.kind == "executed"
    assert ex.calls == [cmd]
    assert run.step_count == 1
    assert run.status == RunStatus.RUNNING


async def test_out_of_scope_step_pauses_for_authorization():
    ex = _Exec()
    sel = _scripted_selector({"fingerprint": ["whatweb http://evil.com"]})
    run = _run(select_step=sel, execute=ex, tools=[_tool("whatweb", "fingerprint", 1)])
    await _drive(run)
    # Out-of-scope no longer terminates — it pauses for operator authorization.
    assert run.status == RunStatus.PAUSED_CONFIRM
    assert run._pause_kind == "scope"
    assert "evil.com" in run._blocked_hosts
    assert ex.calls == []  # nothing executed while paused


async def test_confirm_scope_pause_authorizes_host_and_runs():
    ex = _Exec()
    sel = _scripted_selector({"fingerprint": ["whatweb http://evil.com"]})
    run = _run(select_step=sel, execute=ex, tools=[_tool("whatweb", "fingerprint", 1)])
    await _drive(run)
    assert run.status == RunStatus.PAUSED_CONFIRM and ex.calls == []
    # Operator authorizes the discovered host → it's added to scope and the command runs.
    ev = await run.confirm()
    assert ev.kind == "executed"
    assert ex.calls == ["whatweb http://evil.com"]
    assert "evil.com" in run.config.scope_json.get("domains", [])
    assert run.status == RunStatus.RUNNING


async def test_halt_during_scope_pause_is_terminal():
    ex = _Exec()
    sel = _scripted_selector({"fingerprint": ["whatweb http://evil.com"]})
    run = _run(select_step=sel, execute=ex, tools=[_tool("whatweb", "fingerprint", 1)])
    await _drive(run)
    assert run.status == RunStatus.PAUSED_CONFIRM
    run.halt()
    assert run.status == RunStatus.HALTED
    assert ex.calls == []  # operator declined the out-of-scope host


async def test_step_cap_stops_run():
    ex = _Exec()
    sel = lambda stage, tools, ctx: "nuclei -u http://target.local" if stage == "vuln_scan" else None
    run = _run(select_step=sel, execute=ex, step_cap=2,
               tools=[_tool("nuclei", "vuln_scan", 1)])
    await _drive(run)
    assert run.status == RunStatus.DONE
    assert run.stop_reason == "step_cap"
    assert run.step_count == 2


async def test_stage_step_cap_force_advances_a_churning_stage():
    """A selector that never returns DONE for a stage is force-advanced once the stage
    hits its per-stage budget, so one stage (e.g. recon nmap variants) can't monopolize
    the whole run's step budget and starve later stages."""
    ex = _Exec()
    # recon's selector always proposes another nmap — never returns None.
    sel = lambda stage, tools, ctx: "nmap -p80 target.local" if stage == "recon" else None
    run = _run(select_step=sel, execute=ex, step_cap=99, stage_step_cap=3,
               tools=[_tool("nmap", "recon", 1)])
    events = await _drive(run)
    assert ex.calls == ["nmap -p80 target.local"] * 3  # exactly the cap, then advanced
    assert run.step_count == 3
    assert any(e.kind == "stage_advanced" and e.reason == "stage_cap" for e in events)
    assert run.status == RunStatus.DONE
    assert run.stop_reason == "stages_done"


async def test_time_cap_stops_run():
    ex = _Exec()
    ticks = iter([0.0, 0.0, 5.0, 20.0, 20.0, 20.0])
    sel = lambda stage, tools, ctx: "nuclei -u http://target.local" if stage == "vuln_scan" else None
    run = _run(select_step=sel, execute=ex, now=lambda: next(ticks),
               step_cap=99, time_cap_secs=10.0, tools=[_tool("nuclei", "vuln_scan", 1)])
    await _drive(run)
    assert run.status == RunStatus.DONE
    assert run.stop_reason == "time_cap"


async def test_halt_is_terminal():
    ex = _Exec()
    run = _run(select_step=_scripted_selector({}), execute=ex,
               tools=[_tool("whatweb", "fingerprint", 1)])
    ev = run.halt()
    assert ev.status == RunStatus.HALTED
    assert (await run.step()).kind == "noop"


async def test_enabled_tools_filter_skips_stage():
    ex = _Exec()
    sel = _scripted_selector({"exploit": ["sqlmap -u http://target.local/p?id=1 --batch"]})
    run = _run(select_step=sel, execute=ex, engagement_type="pentest",
               enabled_tools=["sqlmap"],
               tools=[_tool("whatweb", "fingerprint", 1), _tool("sqlmap", "exploit", 2)])
    await _drive(run)
    # whatweb disabled -> fingerprint stage skipped, selector never asked about it
    assert "fingerprint" not in sel.asked
    assert run.status == RunStatus.PAUSED_CONFIRM  # reached the enabled exploit tool


async def test_vuln_assessment_never_reaches_exploit():
    ex = _Exec()
    sel = _scripted_selector({"exploit": ["sqlmap -u http://target.local/p?id=1 --batch"]})
    run = _run(select_step=sel, execute=ex, engagement_type="vuln_assessment",
               tools=[_tool("sqlmap", "exploit", 2)])
    await _drive(run)
    assert run.status == RunStatus.DONE
    assert "exploit" not in sel.asked
    assert ex.calls == []


class _EnvErrExec:
    """Stub executor whose every call looks like a missing-wordlist error."""
    def __init__(self):
        self.calls = []

    def __call__(self, command):
        self.calls.append(command)
        return type("R", (), {"exit_code": 1,
                              "output": "wordlist file does not exist: no such file or directory"})()


async def test_env_errors_do_not_trigger_repeated_failures():
    # A missing wordlist (env error) must NOT kill the run — it's neutral w.r.t. the fatal
    # threshold; the stage just exhausts its step cap and the run advances/finishes.
    ex = _EnvErrExec()
    sel = lambda stage, tools, ctx: ("gobuster dir -u http://target.local/ -w /bad/path.txt"
                                     if stage == "content_discovery" else None)
    run = _run(select_step=sel, execute=ex, step_cap=99, stage_step_cap=4,
               failure_threshold=3, tools=[_tool("gobuster", "content_discovery", 1)])
    await _drive(run)
    assert run.status != RunStatus.ERROR
    assert run.status == RunStatus.DONE
    assert len(ex.calls) == 4  # ran the stage cap, never tripped repeated_failures


async def test_repeated_failures_end_in_error():
    ex = _Exec(exit_code=1)
    sel = lambda stage, tools, ctx: "nuclei -u http://target.local" if stage == "vuln_scan" else None
    run = _run(select_step=sel, execute=ex, step_cap=99, failure_threshold=3,
               tools=[_tool("nuclei", "vuln_scan", 1)])
    await _drive(run)
    assert run.status == RunStatus.ERROR
    assert run.stop_reason == "repeated_failures"
    assert len(ex.calls) == 3


async def test_lint_flagged_command_is_never_executed():
    ex = _Exec()
    sel = _scripted_selector({"vuln_scan": ["nuclei --bogusflag http://target.local"]})
    run = _run(select_step=sel, execute=ex,
               lint=lambda c: ["nuclei: flag `--bogusflag` is not in the local reference"],
               tools=[_tool("nuclei", "vuln_scan", 1)])
    events = await _drive(run)
    assert ex.calls == []  # flagged command never ran
    assert any(e.kind == "rejected" and "lint" in (e.reason or "") for e in events)
    assert run.status == RunStatus.DONE  # advanced past it, finished cleanly


async def test_async_execute_is_awaited():
    calls = []
    async def aexec(command):
        calls.append(command)
        return type("R", (), {"exit_code": 0})()
    sel = _scripted_selector({"fingerprint": ["whatweb http://target.local"]})
    run = _run(select_step=sel, execute=aexec, tools=[_tool("whatweb", "fingerprint", 1)])
    await _drive(run)
    assert calls == ["whatweb http://target.local"]
    assert run.step_count == 1


# ==== W4: deterministic I/O-typed chaining integration =========================
from src.autopilot.chaining import make_chain_step


def _tool4(name, stage, tier, *, consumes=None, produces=None, chain_template=None):
    return ToolDefinition(name=name, purpose="t", binary=name, stage=stage, tier=tier,
                          consumes=consumes or [], produces=produces or [],
                          chain_template=chain_template)


async def _drive_batch(run, max_iters=50):
    """Turn the crank via step_batch() (the driver's real entry) until terminal/paused."""
    events = []
    for _ in range(max_iters):
        if run.status == RunStatus.PAUSED_CONFIRM:
            break
        evs = await run.step_batch()
        events.extend(evs)
        if any(e.kind == "noop" for e in evs):
            break
        if run.status in (RunStatus.DONE, RunStatus.HALTED, RunStatus.ERROR,
                          RunStatus.BLOCKED, RunStatus.PAUSED_CONFIRM):
            break
    return events


async def test_chain_command_executes_and_bypasses_llm_selector():
    # A chain that supplies fingerprint's command means the LLM step-selector is never consulted
    # for that stage; the executed step is tagged selected_by='chain'.
    ex = _Exec()
    sel = _scripted_selector({"fingerprint": ["whatweb LLM_SHOULD_NEVER_RUN"]})
    chain = lambda stage, tools, facts: ("whatweb http://target.local/"
                                         if stage == "fingerprint" else None)
    run = _run(select_step=sel, execute=ex, chain=chain, stage_step_cap=1,
               tools=[_tool("whatweb", "fingerprint", 1)])
    events = await _drive(run)
    assert ex.calls == ["whatweb http://target.local/"]
    assert sel.asked == []  # LLM step-selector never consulted — chaining supplied the command
    assert any(e.kind == "executed" and e.selected_by == "chain" for e in events)


async def test_chained_tier2_command_still_pauses_for_confirm():
    # INVARIANT: a chained Tier-2 command flows through the same tier gate and parks at
    # PAUSED_CONFIRM — chaining cannot skip the confirm. Proven for sqlmap AND httpx-toolkit.
    for cmd, tool in (
        ("sqlmap -u http://target.local/p?id=1 --batch", _tool("sqlmap", "exploit", 2)),
        ("httpx-toolkit -u http://target.local/", _tool("httpx-toolkit", "fingerprint", 2)),
    ):
        ex = _Exec()
        chain = lambda stage, tools, facts, _c=cmd: _c
        run = _run(select_step=_scripted_selector({}), execute=ex, chain=chain,
                   engagement_type="pentest", tools=[tool])
        events = await _drive(run)
        assert run.status == RunStatus.PAUSED_CONFIRM
        assert ex.calls == []  # nothing ran while paused
        assert any(e.kind == "paused" and e.pause_kind == "tier2" and e.selected_by == "chain"
                   for e in events)


async def test_chained_out_of_scope_command_still_scope_pauses():
    # INVARIANT: a chained command targeting an out-of-scope host still hits the scope gate and
    # pauses for authorization — the load-bearing defence against a poisoned typed fact.
    ex = _Exec()
    chain = lambda stage, tools, facts: ("whatweb http://evil.com/"
                                         if stage == "fingerprint" else None)
    run = _run(select_step=_scripted_selector({}), execute=ex, chain=chain,
               tools=[_tool("whatweb", "fingerprint", 1)])
    events = await _drive(run)
    assert run.status == RunStatus.PAUSED_CONFIRM
    assert run._pause_kind == "scope"
    assert "evil.com" in run._blocked_hosts
    assert ex.calls == []
    assert any(e.kind == "paused" and e.pause_kind == "scope" and e.selected_by == "chain"
               for e in events)


async def test_chain_returns_none_falls_through_to_llm_selector():
    ex = _Exec()
    sel = _scripted_selector({"fingerprint": ["whatweb http://target.local/"]})
    chain = lambda stage, tools, facts: None  # chainer declines every step
    run = _run(select_step=sel, execute=ex, chain=chain,
               tools=[_tool("whatweb", "fingerprint", 1)])
    events = await _drive(run)
    assert ex.calls == ["whatweb http://target.local/"]
    assert "fingerprint" in sel.asked  # LLM selector picked it
    assert any(e.kind == "executed" and e.selected_by == "llm" for e in events)


async def test_deterministic_chaining_false_never_consults_chain():
    # INVARIANT: the kill-switch keeps the chainer out of the loop entirely.
    ex = _Exec()
    consulted = []
    def chain(stage, allowed_tools, facts):
        consulted.append(stage)
        return "whatweb http://target.local/"
    sel = _scripted_selector({"fingerprint": ["whatweb http://target.local/"]})
    run = _run(select_step=sel, execute=ex, chain=chain, deterministic_chaining=False,
               tools=[_tool("whatweb", "fingerprint", 1)])
    await _drive(run)
    assert consulted == []                       # chainer never consulted
    assert "fingerprint" in sel.asked            # LLM selector used instead
    assert ex.calls == ["whatweb http://target.local/"]


async def test_chain_none_run_is_byte_identical_to_no_chain():
    # Backward-compat: chain=None behaves exactly like a run constructed without a chainer.
    def build(**kw):
        ex = _Exec()
        sel = _scripted_selector({"fingerprint": ["whatweb http://target.local/"]})
        run = _run(select_step=sel, execute=ex,
                   tools=[_tool("whatweb", "fingerprint", 1)], **kw)
        return ex, run
    ex_a, run_a = build()                 # no chain kwarg at all
    ex_b, run_b = build(chain=None)       # explicit chain=None
    await _drive(run_a)
    await _drive(run_b)
    assert ex_a.calls == ex_b.calls
    assert run_a.status == run_b.status == RunStatus.DONE
    assert run_a.step_count == run_b.step_count == 1


class _PortExec:
    """Executor whose every command reports the same two open http ports."""
    def __init__(self):
        self.calls = []
    def __call__(self, command):
        self.calls.append(command)
        return type("R", (), {"exit_code": 0,
                              "output": "80/tcp open http\n443/tcp open https\n"})()


async def test_batched_command_fact_feeds_a_later_chained_step():
    # COMPOSITION WITH W3: facts produced by a BATCHED (parallel) command must reach the chainer.
    # A two-command recon batch runs concurrently (via _run_parallel, which never calls
    # _run_command); its typed open_ports must still land in the fact store and drive a later
    # chained fingerprint command — proving fact population is a shared chokepoint, not
    # _run_command-only.
    tools = [
        _tool4("nmap", "recon", 1, produces=["open_ports"]),
        _tool4("whatweb", "fingerprint", 1, consumes=["open_ports"],
               chain_template="whatweb -p {ports} {target}"),
    ]
    ex = _PortExec()
    batch_script = {"recon": [["nmap -p1 target.local", "nmap -p2 target.local"]]}
    def select_batch(stage, allowed_tools, ctx):
        q = batch_script.get(stage, [])
        return q.pop(0) if q else []
    chain = make_chain_step({"domains": ["target.local"], "ips": [], "cidrs": []}, tools=tools)
    run = _run(select_step=_scripted_selector({}), execute=ex, chain=chain,
               select_batch=select_batch, tools=tools)
    events = await _drive_batch(run)
    # recon fanned out two independent commands concurrently...
    assert "nmap -p1 target.local" in ex.calls and "nmap -p2 target.local" in ex.calls
    # ...their typed output populated the run facts via the batch fold (not _run_command)...
    assert run._facts.get("open_ports") == ["80", "443"]
    # ...and the chainer consumed those facts to build the fingerprint command with NO LLM call.
    assert "whatweb -p 80,443 target.local" in ex.calls
    assert any(e.kind == "executed" and e.command == "whatweb -p 80,443 target.local"
               and e.selected_by == "chain" for e in events)
