"""Audit Unit 1 — autopilot time-cap + scope-gate hardening (items S4, S7, S8).

S4: an unattended autopilot step can never run UNCAPPED — the executor's _resolve_timeout forces
    a positive cap when the configured timeout is 0/None/negative — WITHOUT truncating a long
    scan at an arbitrary constant (a positive configured timeout is honored). (review-hardened)
S7: DNS-based scope expansion (resolve a scope domain to admit its IPs) is ON by default so
    domain-only engagements can scan a domain's own IP; it can be DISABLED per engagement.
S8: a no-target command is a local/agent op and is allowed in both modes; the unattended
    defence is chaining containment + the tier gate, not a blanket no-target block.
"""
from __future__ import annotations

from src.config import AppConfig, ExecutionConfig
from src.safeguards import executor, scope_gate
import src.autopilot.runner as runner


# ── S4: per-step timeout ────────────────────────────────────────────────────────
def _cfg(timeout_seconds):
    return AppConfig(execution=ExecutionConfig(timeout_seconds=timeout_seconds))


def test_resolve_timeout_attended_keeps_zero_as_no_limit(monkeypatch):
    monkeypatch.setattr(executor, "get_config", lambda: _cfg(300))
    # Attended: 0 means "no auto-kill" (operator halts by hand) — preserved.
    assert executor._resolve_timeout(0, unattended=False) == 0
    # None → the configured default.
    assert executor._resolve_timeout(None, unattended=False) == 300
    # A positive value is passed through untouched.
    assert executor._resolve_timeout(120, unattended=False) == 120


def test_resolve_timeout_unattended_is_always_positive(monkeypatch):
    monkeypatch.setattr(executor, "get_config", lambda: _cfg(300))
    # Unattended: a 0/None/negative can never mean "never kill".
    assert executor._resolve_timeout(0, unattended=True) == 300
    assert executor._resolve_timeout(None, unattended=True) == 300
    assert executor._resolve_timeout(-5, unattended=True) == 300
    # A caller-supplied positive per-step cap is honored.
    assert executor._resolve_timeout(90, unattended=True) == 90


def test_resolve_timeout_unattended_falls_back_when_config_default_is_zero(monkeypatch):
    # Operator disabled the auto-kill globally (timeout_seconds=0) — an unattended step must
    # STILL be capped, by the hard safety default, not run forever.
    monkeypatch.setattr(executor, "get_config", lambda: _cfg(0))
    capped = executor._resolve_timeout(None, unattended=True)
    assert capped == executor._UNATTENDED_MIN_TIMEOUT
    assert capped > 0
    # Attended with config 0 still means no limit.
    assert executor._resolve_timeout(None, unattended=False) == 0


class _RecordingProvider:
    """Captures the kwargs the autopilot passes to the provider."""
    def __init__(self):
        self.kw = None

    async def stream_command(self, command, engagement_id, agent_name, scope_json, **kw):
        self.kw = kw
        yield "\n[exit code: 0]\n"


async def test_autopilot_step_runs_capped_but_not_hard_truncated(monkeypatch):
    fake = _RecordingProvider()
    monkeypatch.setattr(runner, "get_execution_provider", lambda: fake)
    execute = runner.make_provider_execute("eng1", {"domains": ["target.local"]})
    await execute("whatweb http://target.local")
    assert fake.kw.get("unattended") is True
    # The step defers the cap to the executor (timeout=None → configured default) rather than
    # forcing an arbitrary constant that would truncate a long scan.
    assert fake.kw.get("timeout") is None


def test_configured_long_timeout_is_honored_not_capped(monkeypatch):
    # A long-running scan config (1800s) must be honored for unattended steps, not clamped.
    monkeypatch.setattr(executor, "get_config", lambda: _cfg(1800))
    assert executor._resolve_timeout(None, unattended=True) == 1800


# ── S7: DNS scope expansion is ON by default, disable-able ──────────────────────
def test_dns_expansion_on_by_default_admits_resolved_ip(monkeypatch):
    monkeypatch.setattr(scope_gate, "_resolve_domain_ips",
                        lambda domain: frozenset({"93.184.216.34"}))
    scope = {"domains": ["example.com"], "cidrs": [], "ips": []}
    # The target IP is what example.com resolves to; by default that authorized host is in scope.
    res = scope_gate.check_scope("nmap 93.184.216.34", scope)
    assert res.allowed is True


def test_dns_expansion_can_be_disabled_to_harden(monkeypatch):
    calls = {"n": 0}

    def _fake_resolve(domain):
        calls["n"] += 1
        return frozenset({"93.184.216.34"})

    monkeypatch.setattr(scope_gate, "_resolve_domain_ips", _fake_resolve)
    scope = {"domains": ["example.com"], "cidrs": [], "ips": [],
             "resolve_dns_expansion": False}
    res = scope_gate.check_scope("nmap 93.184.216.34", scope)
    assert res.allowed is False
    assert "93.184.216.34" in res.blocked_targets
    assert calls["n"] == 0  # expansion disabled → resolver not even consulted


# ── S8: no-target command is a local op, allowed in both modes ───────────────────
def test_no_target_allowed_when_attended():
    res = scope_gate.check_scope("whoami", {"domains": [], "cidrs": [], "ips": []})
    assert res.allowed is True


def test_no_target_allowed_when_unattended():
    # Reconsidered (review): a no-target local op is allowed unattended too — the tier gate and
    # chaining containment are the unattended defences, not a blanket no-target block.
    res = scope_gate.check_scope("whoami", {"domains": [], "cidrs": [], "ips": []},
                                 unattended=True)
    assert res.allowed is True


def test_out_of_scope_target_still_blocked_unattended():
    scope = {"domains": ["target.local"], "cidrs": [], "ips": []}
    res = scope_gate.check_scope("whatweb http://evil.example.com", scope, unattended=True)
    assert res.allowed is False
