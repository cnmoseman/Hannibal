"""Slice 4 — EASM scoring map, fingerprint runner, select gate."""
from __future__ import annotations

import asyncio

from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.scoring import score_node, signals_from_fingerprint
from src.osint.active_funnel.stages import run_fingerprint, run_select


def _run(gen):
    async def drive():
        return [ev async for ev in gen]
    return asyncio.run(drive())


# ── scoring map ───────────────────────────────────────────────────────────────

def test_signals_from_role_and_fingerprint():
    sig = signals_from_fingerprint("admin.acme.com", {
        "scheme": "https", "http_status": 200, "login_panel": True,
        "server": "Apache/2.2", "waf": [], "tls": {"expired": True},
        "security": {"missing": ["content-security-policy"]},
    })
    assert sig["admin_tools"] and sig["admin_titles"]      # role: admin interface
    assert sig["https_auth"]                                # login over https
    assert sig["version_disclosure"] and sig["unshielded_cdn"]
    assert sig["expired_tls"] and sig["missing_sec_headers"]


def test_score_node_admin_scores_higher_than_bland():
    hot, _ = score_node("admin.acme.com", {
        "scheme": "https", "login_panel": True, "server": "nginx/1.1",
        "waf": [], "tls": {"expired": True}, "security": {"missing": ["x"]},
    })
    cold, _ = score_node("cdn.acme.com", {"scheme": "https", "waf": ["cloudflare"]})
    assert hot > cold
    assert 0 <= hot <= 100 and 0 <= cold <= 100


def test_http_login_signal_when_plaintext():
    sig = signals_from_fingerprint("login.acme.com", {"scheme": "http", "login_panel": True})
    assert sig.get("http_login") and "https_auth" not in sig


# ── fingerprint runner ────────────────────────────────────────────────────────

def test_run_fingerprint_scores_and_enriches_ready_nodes():
    f = Funnel("e")
    f.seed(["admin.acme.com"], [])
    n = f.nodes["admin.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL):
        n.advance_to(s)
    n.data["scheme"] = "https"

    async def fake_fp(node):
        return {"http_status": 200, "server": "nginx", "login_panel": True,
                "waf": [], "tls": {"expired": True}, "security": {"missing": ["csp"]}}

    events = _run(run_fingerprint(f, fingerprint=fake_fp))
    assert events[0]["stage"] == "fingerprint" and events[0]["passed"]
    assert events[0]["score"] > 0
    assert n.stage == Stage.FINGERPRINT
    assert n.data["score"] == events[0]["score"] and n.data["login_panel"] is True


# ── select gate ───────────────────────────────────────────────────────────────

def test_run_select_handpick_only():
    # Select promotes ONLY hand-picked hosts; score is informational (no auto-promote).
    f = Funnel("e")
    f.seed(["hot.acme.com", "cold.acme.com", "picked.acme.com"], [])
    for v in f.nodes:
        for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
            f.nodes[v].advance_to(s)
    f.nodes["hot.acme.com"].data["score"] = 80        # high score, but NOT picked
    f.nodes["cold.acme.com"].data["score"] = 20       # low score, not picked
    f.nodes["picked.acme.com"].data["score"] = 10     # low score BUT hand-picked
    f.nodes["picked.acme.com"].selected = True

    events = _run(run_select(f))
    by = {e["node"]: e for e in events}
    # Only the hand-picked host advances — a high score no longer promotes on its own.
    assert by["picked.acme.com"]["passed"] and f.nodes["picked.acme.com"].stage == Stage.SELECT
    assert not by["hot.acme.com"]["passed"]
    assert f.nodes["hot.acme.com"].eliminated_stage == Stage.SELECT
    assert "not selected" in f.nodes["hot.acme.com"].eliminated_reason
    assert not by["cold.acme.com"]["passed"]
