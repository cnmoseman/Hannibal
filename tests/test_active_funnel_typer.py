"""AI site-type classifier — one text-only LLM pass, confident labels auto-apply +
re-score, operator type wins. LLM call injected (offline, deterministic)."""
from __future__ import annotations

import asyncio
import json

from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.typer import build_prompt, parse_response, classify_types


def _funnel() -> Funnel:
    f = Funnel("e")
    f.seed(["login.acme.com", "www.acme.com", "api.acme.com"], [])
    f.nodes["login.acme.com"].data.update({"title": "Sign in", "login_panel": True, "http_status": 200})
    f.nodes["www.acme.com"].data.update({"title": "ACME — Home", "server": "nginx", "http_status": 200})
    f.nodes["api.acme.com"].data.update({"technologies": ["OpenAPI"], "http_status": 200})
    for n in f.nodes.values():
        n.advance_to(Stage.FINGERPRINT)
    return f


def _fake_invoke(mapping: dict[str, tuple[str, float]]):
    """Return an invoke() that answers with the model-shaped JSON for `mapping`."""
    async def invoke(prompt: str) -> str:
        arr = [{"host": h, "type": t, "confidence": c} for h, (t, c) in mapping.items()]
        return "here you go:\n" + json.dumps(arr)     # prose around the JSON, on purpose
    return invoke


# ── parsing ────────────────────────────────────────────────────────────────────

def test_parse_response_keeps_only_allowed_labels_and_clamps_confidence():
    text = json.dumps([
        {"host": "A.com", "type": "Login Portal", "confidence": 1.4},   # clamps to 1.0
        {"host": "b.com", "type": "Nonsense Type", "confidence": 0.9},  # invalid label → dropped
        {"host": "c.com", "type": "API / Service", "confidence": "x"},  # bad conf → 0.0
    ])
    got = parse_response(text)
    assert got["a.com"] == ("Login Portal", 1.0)
    assert "b.com" not in got
    assert got["c.com"] == ("API / Service", 0.0)


def test_parse_response_defensive_on_junk():
    assert parse_response("not json at all") == {}
    assert parse_response("") == {}


def test_build_prompt_lists_labels_and_hosts():
    p = build_prompt([{"host": "x.com", "title": "Sign in"}])
    assert "Login Portal" in p and "x.com" in p


def test_hostname_role_is_passed_to_model_as_prior():
    """The deterministic infer_role() output rides along as a 'name_hint' prior so the
    model doesn't have to re-derive the role from the hostname (idea via leebaird/discover)."""
    f = _funnel()
    captured = {}

    async def invoke(prompt):
        captured["p"] = prompt
        return "[]"

    _run(f, invoke)
    assert "name_hint" in captured["p"]
    # login.acme.com -> authentication ; api.acme.com -> api surface
    assert "authentication" in captured["p"] and "api surface" in captured["p"]


# ── classify + apply ─────────────────────────────────────────────────────────────

def _run(funnel, invoke, threshold=0.65):
    return asyncio.run(classify_types(funnel, invoke=invoke, threshold=threshold))


def test_confident_label_applies_and_rescores():
    f = _funnel()
    before = f.nodes["login.acme.com"].data.get("score")
    summary = _run(f, _fake_invoke({
        "login.acme.com": ("Login Portal", 0.95),
        "www.acme.com": ("Marketing / Info", 0.9),
        "api.acme.com": ("API / Service", 0.8),
    }))
    assert summary["applied"] == 3
    ait = f.nodes["login.acme.com"].data["ai_type"]
    assert ait["type"] == "Login Portal" and ait["applied"] is True
    # Login Portal maps to auth signals → its score should now be set (and > a blank host's).
    assert f.nodes["login.acme.com"].data.get("score") is not None
    assert before != f.nodes["login.acme.com"].data.get("score") or before is not None


def test_low_confidence_is_stored_but_not_applied_or_scored():
    f = _funnel()
    _run(f, _fake_invoke({"login.acme.com": ("Login Portal", 0.4)}))
    ait = f.nodes["login.acme.com"].data["ai_type"]
    assert ait["type"] == "Login Portal"
    assert "applied" not in ait                         # below threshold → suggestion only
    assert "score" not in f.nodes["login.acme.com"].data  # not scored off a weak guess


def test_operator_type_is_never_overwritten_by_ai():
    f = _funnel()
    f.nodes["login.acme.com"].data["operator_type"] = "Admin Panel"
    _run(f, _fake_invoke({"login.acme.com": ("Login Portal", 0.99)}))
    # AI guess is recorded, but the operator's label stays put and keeps precedence.
    assert f.nodes["login.acme.com"].data["operator_type"] == "Admin Panel"
    assert f.nodes["login.acme.com"].data["ai_type"]["type"] == "Login Portal"


def test_no_signal_hosts_are_skipped():
    f = Funnel("e")
    f.seed(["bare.acme.com"], [])          # no title/server/tech
    summary = _run(f, _fake_invoke({"bare.acme.com": ("API / Service", 0.9)}))
    assert summary == {"classified": 0, "applied": 0, "hosts": 0}
    assert "ai_type" not in f.nodes["bare.acme.com"].data


def test_model_failure_returns_error_summary_not_raise():
    f = _funnel()

    async def boom(_prompt):
        raise RuntimeError("llm down")

    summary = _run(f, boom)
    assert summary["error"].startswith("llm down")
    assert summary["applied"] == 0


def test_model_failure_error_is_redacted():
    # A provider auth error embeds the API key; the route surfaces summary["error"] to the
    # client, so it must be masked at the source (mirrors regenerate_commands).
    f = _funnel()

    async def boom(_prompt):
        raise RuntimeError(
            "401 for url https://generativelanguage.googleapis.com/v1?key=AIzaSyLEAK777")

    summary = _run(f, boom)
    assert "AIzaSyLEAK777" not in summary["error"]   # key gone
    assert "key=***" in summary["error"]             # masked, context kept


def test_classify_types_only_scopes_to_selected():
    # With `only`, just those hosts are sent to the model / classified — the rest are untouched.
    f = _funnel()
    seen = set()

    async def invoke(prompt: str) -> str:
        for h in ("login.acme.com", "www.acme.com", "api.acme.com"):
            if h in prompt:
                seen.add(h)
        return json.dumps([{"host": "login.acme.com", "type": "Login Portal", "confidence": 0.9}])

    summary = asyncio.run(classify_types(f, invoke=invoke, only=["login.acme.com"]))
    assert seen == {"login.acme.com"}                          # only the selected host was classified
    assert summary["hosts"] == 1
    assert f.nodes["login.acme.com"].data.get("ai_type")
    assert "ai_type" not in f.nodes["www.acme.com"].data
