"""Compact-context mode: trim the chat prompt for small/local models.

When llm.compact_context is on, the ATT&CK taxonomy is injected only for analysis/reporting
turns and chat history is capped. When off, behaviour is unchanged (ATT&CK everywhere, full
history)."""
from types import SimpleNamespace

import pytest

from src.agents import graph


def _fake_cfg(compact: bool):
    return SimpleNamespace(llm=SimpleNamespace(compact_context=compact))


@pytest.fixture
def compact_on(monkeypatch):
    monkeypatch.setattr(graph, "get_config", lambda: _fake_cfg(True))


@pytest.fixture
def compact_off(monkeypatch):
    monkeypatch.setattr(graph, "get_config", lambda: _fake_cfg(False))


@pytest.fixture
def sentinel_attack(monkeypatch):
    """Replace the real ATT&CK dump with a marker so presence/absence is trivial to assert."""
    monkeypatch.setattr(graph, "format_attack_context", lambda: "ATTACK_TAXONOMY")


# ── _compact_mode ────────────────────────────────────────────────────────────────────
def test_flag_on(compact_on):
    assert graph._compact_mode() is True


def test_flag_off(compact_off):
    assert graph._compact_mode() is False


# ── _attack_ctx_for ──────────────────────────────────────────────────────────────────
def test_compact_skips_attack_for_command_roles(compact_on, sentinel_attack):
    for role in ("recon", "exploitation", "scripting", "advisor", "direct"):
        assert graph._attack_ctx_for(role) == "", role
    # …but keeps it where it earns its keep.
    for role in ("analyst", "reporting"):
        assert graph._attack_ctx_for(role) == "ATTACK_TAXONOMY", role


def test_off_keeps_attack_everywhere(compact_off, sentinel_attack):
    for role in ("recon", "direct", "analyst", "reporting"):
        assert graph._attack_ctx_for(role) == "ATTACK_TAXONOMY", role


# ── _history ─────────────────────────────────────────────────────────────────────────
def test_compact_caps_history(compact_on):
    msgs = list(range(20))
    out = graph._history({"messages": msgs})
    assert out == msgs[-graph._COMPACT_HISTORY_MSGS:]
    assert len(out) == graph._COMPACT_HISTORY_MSGS


def test_off_keeps_full_history(compact_off):
    msgs = list(range(20))
    assert graph._history({"messages": msgs}) == msgs


def test_short_history_untouched_even_when_compact(compact_on):
    msgs = [1, 2, 3]
    assert graph._history({"messages": msgs}) == msgs
