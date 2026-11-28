"""Audit-logging wrapper around asyncio.create_subprocess_exec for OSINT tools.

Passive/active recon and the active funnel spawn their CLI tools directly, so
their commands never pass through the command executor that feeds the audit
trail. Routing every OSINT subprocess through this module's
``create_subprocess_exec`` closes that gap: the exact argv that touched a target
is recorded, scoped to the engagement via a contextvar the entry points set.

Auditing is best-effort — a logging failure must never break or block a scan.
"""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import logging
import shlex
from typing import Callable, Optional

log = logging.getLogger(__name__)

# Set by an entry point (run_osint, active-funnel advance, screenshot endpoint)
# for the duration of a run. contextvars are copied into asyncio tasks at
# creation, so tools spawned by nested gather/semaphore fan-out inherit it.
_ctx: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar(
    "osint_audit_ctx", default=None
)


@contextlib.contextmanager
def audit_context(engagement_id: str, agent_name: str = "osint"):
    """Scope OSINT subprocess auditing to an engagement for the duration of a run.

    ``agent_name`` records provenance (e.g. "osint-passive", "active-funnel")
    since these all land as 'executed' audit events.
    """
    token = _ctx.set({"engagement_id": engagement_id, "agent_name": agent_name})
    try:
        yield
    finally:
        # reset() raises if the CM's __exit__ runs in a different context than
        # __enter__ (can happen when a streaming generator is finalized after a
        # client disconnect). Fall back to clearing the var so it never leaks.
        try:
            _ctx.reset(token)
        except ValueError:
            _ctx.set(None)


# An optional per-run observer of every call that reaches this choke point. Set (via
# `call_observer`) by a caller that budgets external calls — the recon engine's passive phase —
# and inherited by the tasks that phase spawns. It is called BEFORE the call is made, with
# ("api" | "subprocess", label); if it raises, the call is NOT made and the exception propagates
# to the tool, so an over-budget call is refused rather than merely counted. Unset = no-op.
_observer: contextvars.ContextVar[Optional[Callable[[str, str], None]]] = contextvars.ContextVar(
    "osint_call_observer", default=None
)


@contextlib.contextmanager
def call_observer(observer: Callable[[str, str], None]):
    """Observe (and possibly refuse) every audited API call / tool spawn made inside the block."""
    token = _observer.set(observer)
    try:
        yield
    finally:
        try:
            _observer.reset(token)
        except ValueError:      # exited in a different context (see audit_context)
            _observer.set(None)


def _observe(kind: str, label: str) -> None:
    observer = _observer.get()
    if observer is not None:
        observer(kind, label)   # may raise to refuse the call


async def _resolve_source_ip(ctx: dict) -> Optional[str]:
    """Egress IP a target would see. Resolved once per run, cached on the shared
    context dict so concurrent tools don't each trigger the lookup."""
    if "source_ip" in ctx:
        return ctx["source_ip"]
    ip: Optional[str] = None
    try:
        from src.safeguards.executor import public_egress_ip
        ip = await asyncio.to_thread(public_egress_ip)
    except Exception:
        ip = None
    ctx["source_ip"] = ip
    return ip


def count_call(service: str) -> None:
    """Count one outbound third-party request against the active call budget, without writing an
    audit row. For the high-volume, keyless lookups the passive sweep makes (DoH, crt.sh, RDAP,
    ARIN, SEC, Wayback, …) that are not individually audit-logged. Called BEFORE the request: if a
    budget observer is active and the budget is spent it raises, and the request is not made.
    Outside a budgeted phase it is a no-op."""
    _observe("api", service)


async def record_api_call(service: str, endpoint: str, *, target: Optional[str] = None) -> None:
    """Audit a keyed/enrichment API HTTP call (Shodan/Censys/AbuseIPDB/Dehashed/…).

    These reach external services over httpx rather than a subprocess, so the
    ``create_subprocess_exec`` wrapper never sees them. Records the endpoint URL
    only — never the credential, which travels in params/headers this helper does
    not format in. Like the subprocess path it's best-effort and a pure no-op
    outside an ``audit_context``, so it's safe to call unconditionally.
    """
    _observe("api", service)
    ctx = _ctx.get()
    if not ctx:
        return
    try:
        from src.safeguards import audit_trail
        audit_trail.record_osint_command(
            ctx["engagement_id"], ctx["agent_name"], f"{service} API {endpoint}",
            target=target, source_ip=await _resolve_source_ip(ctx),
        )
    except Exception:
        log.debug("OSINT API audit logging failed", exc_info=True)


async def create_subprocess_exec(program, *args, target: Optional[str] = None, **kwargs):
    """Drop-in for asyncio.create_subprocess_exec that audit-logs the argv.

    Identical signature/return to the asyncio original except for the optional
    ``target`` kwarg (recorded, not passed through). Outside an ``audit_context``
    it's a pure pass-through, so it's safe everywhere.
    """
    _observe("subprocess", str(program))
    ctx = _ctx.get()
    if ctx:
        try:
            from src.safeguards import audit_trail
            cmd = " ".join(shlex.quote(str(a)) for a in (program, *args))
            audit_trail.record_osint_command(
                ctx["engagement_id"], ctx["agent_name"], cmd,
                target=target, source_ip=await _resolve_source_ip(ctx),
            )
        except Exception:
            log.debug("OSINT audit logging failed", exc_info=True)
    return await asyncio.create_subprocess_exec(program, *args, **kwargs)


async def run_with_timeout(program, *args, timeout, target: Optional[str] = None, **kwargs):
    """Spawn ``program`` via this module's audit-logging ``create_subprocess_exec``,
    wait up to ``timeout`` seconds for it to finish, and return its stdout bytes.

    Consolidates the spawn -> ``asyncio.wait_for(proc.communicate(), timeout=…)`` ->
    kill-on-timeout pattern hand-copied across the OSINT tools. On ANY exit path — the
    timeout, an operator Halt / client disconnect (``CancelledError``, a BaseException),
    or any other error — the child is killed and reaped in the ``finally`` (so no zombie
    or leaked process, and no orphaned daemon a tool may have forked) before the exception
    propagates, letting each caller keep its own bespoke timeout handling (return a status
    dict, read a partial logfile, skip to the next repo, …). Mirrors the kill+wait teardown
    in ``src.safeguards.executor._exec_stream``.

    ``target`` is forwarded to ``create_subprocess_exec`` for audit logging; all other
    kwargs (``stdout``/``stderr``/``cwd``/``env``/…) pass through to the subprocess
    unchanged. Callers that need stderr or the return code, feed stdin via
    ``communicate(input=…)``, or manage their own process group should keep calling
    ``create_subprocess_exec`` directly.
    """
    proc = await create_subprocess_exec(program, *args, target=target, **kwargs)
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout
    finally:
        # Never orphan the child, whatever exit path we take. asyncio.wait_for cancels
        # communicate() on timeout but leaves the process running; a cancelled task
        # (operator Halt / client disconnect) raises CancelledError — a BaseException
        # the callers' `except asyncio.TimeoutError`/`except Exception` never catch, so
        # without this finally the child (and any daemon it forked, e.g. amass) leaks.
        # Kill synchronously first so the teardown happens even if the reap await is
        # itself interrupted by re-cancellation.
        if proc.returncode is None:
            try:
                proc.kill()
            except Exception:
                pass
            with contextlib.suppress(Exception):
                await proc.wait()
