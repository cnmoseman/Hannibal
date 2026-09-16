"""Agentic AI attribution judge (offline — model + web tools are injected).

Covers verdict mapping, action/verdict parsing, the SEARCH/FETCH/VERDICT loop, the
passive-only forbid set, and that turning the judge on makes it the PRIMARY verdict.
"""
import asyncio

from src.osint import attribution as A
from src.osint import attribution_ai as aj
from src.osint.attribution import CompanyIdentity


# ── verdict mapping ───────────────────────────────────────────────────────────
def test_skill_verdicts_map_to_panel_states():
    assert aj.to_panel("owned") == aj.VERIFIED
    assert aj.to_panel("operated") == aj.VERIFIED
    assert aj.to_panel("affiliated") == aj.NEEDS_REVIEW
    assert aj.to_panel("unrelated") == aj.NO_MATCH
    assert aj.to_panel("unregistered") == aj.NO_MATCH
    assert aj.to_panel("garbage") == aj.NEEDS_REVIEW      # unknown → conservative


# ── action / verdict parsing ──────────────────────────────────────────────────
def test_parse_action_pulls_the_three_verbs():
    assert aj._parse_action("FETCH https://crt.sh/?q=x.com") == ("fetch", "https://crt.sh/?q=x.com")
    assert aj._parse_action("SEARCH who owns example")[0] == "search"
    assert aj._parse_action("nonsense line") == ("", "")


def test_parse_action_keeps_multiline_verdict_json():
    raw = 'VERDICT\n{"verdict":"owned",\n"confidence":0.9,"reason":"r","sources":["u"]}'
    kind, arg = aj._parse_action(raw)
    assert kind == "verdict" and arg.startswith("{") and arg.endswith("}")


def test_parse_verdict_validates_and_clamps():
    good = aj._parse_verdict('{"verdict":"owned","confidence":5,"reason":"r","sources":["u1","u2"]}')
    assert good["verdict"] == "owned" and good["confidence"] == 1.0 and good["panel"] == aj.VERIFIED
    assert good["sources"] == ["u1", "u2"]
    assert aj._parse_verdict('{"verdict":"maybe"}') is None      # not a skill verdict
    assert aj._parse_verdict("no json here") is None


# ── record_facts surfaces AS-owner context to the judge ─────────────────────
def test_record_facts_includes_as_owner_when_present():
    """When verify() stashes an as_owner sub-record into the RDAP record dict, the
    judge's prompt shows the AS attribution alongside the domain-side facts. This is
    what grounds the LLM's verdict in registry-authoritative network ownership."""
    rec = {
        "found": True, "source_server": "rdap.example",
        "contacts": {"registrant": {"org": "Test Inc."}},
        "emails": ["dnsadmin@test.com"], "nameservers": ["ns1.test.com"],
        "as_owner": {"asn": "64500", "as_name": "TEST-CORP",
                     "descr": "Test Inc. hosting", "source_server": "rest.db.ripe.net"},
    }
    out = aj._record_facts(rec)
    assert "AS64500" in out
    assert "TEST-CORP" in out
    assert "rest.db.ripe.net" in out


def test_record_facts_skips_as_owner_when_absent():
    rec = {
        "found": True, "source_server": "rdap.example",
        "contacts": {"registrant": {"org": "Test Inc."}}, "emails": [], "nameservers": [],
    }
    out = aj._record_facts(rec)
    assert "AS" not in out
    assert "netblock" not in out


# ── the agent loop ────────────────────────────────────────────────────────────
def _identity():
    return CompanyIdentity.build(["Nordwave"], ["nordwave.com"])


def test_judge_runs_search_then_fetch_then_verdict():
    script = iter([
        "SEARCH who owns novaplat.fi",
        "FETCH https://crt.sh/?q=novaplat.fi&output=json",
        'VERDICT {"verdict":"owned","confidence":0.88,"reason":"registrant Nordwave; cert O= match","sources":["https://crt.sh/?q=novaplat.fi"]}',
    ])
    seen = {"fetch": [], "search": []}

    async def invoke(_prompt):
        return next(script)

    async def fetch(url, forbid):
        seen["fetch"].append((url, forbid))
        return "[200 crt.sh] subject O=Nordwave Technologies Inc"

    async def search(q, num=6):
        seen["search"].append(q)
        return "- Nordwave — https://nordwave.com — corporate site"

    res = asyncio.run(aj.judge("novaplat.fi", _identity(), invoke=invoke, fetch=fetch, search=search))
    assert res["verdict"] == "owned" and res["panel"] == aj.VERIFIED
    assert res["confidence"] == 0.88 and res["sources"]
    assert seen["search"] == ["who owns novaplat.fi"]
    # the candidate + known company domains are handed to fetch as the passive-only forbid set
    assert seen["fetch"][0][1] == {"novaplat.fi", "nordwave.com"}


def test_judge_forces_a_verdict_when_steps_run_out():
    # model keeps searching forever; after max_steps it's asked once more and finally commits.
    calls = {"n": 0}

    async def invoke(prompt):
        calls["n"] += 1
        if "out of actions" in prompt:
            return 'VERDICT {"verdict":"unrelated","confidence":0.3,"reason":"nothing links it","sources":[]}'
        return "SEARCH still looking"

    async def search(q, num=6):
        return "(no results)"

    res = asyncio.run(aj.judge("x.com", _identity(), invoke=invoke,
                               fetch=None, search=search, max_steps=3))
    assert res["verdict"] == "unrelated" and res["panel"] == aj.NO_MATCH
    assert calls["n"] == 4                              # 3 loop steps + 1 forced final


def test_judge_flags_failure_when_model_dies():
    async def invoke(_prompt):
        raise RuntimeError("model down")
    res = asyncio.run(aj.judge("x.com", _identity(), invoke=invoke, fetch=None,
                               search=lambda *a, **k: None))
    # No longer a silent None — a failure marker (no panel) so the caller/UI can flag it.
    assert res and res.get("ai_judge_failed") is True
    assert res.get("panel") is None


def test_judge_flags_failure_when_no_valid_verdict_produced():
    async def invoke(_prompt):
        return "SEARCH forever, never a verdict"

    async def search(q, num=6):
        return "(no results)"
    res = asyncio.run(aj.judge("x.com", _identity(), invoke=invoke, fetch=None,
                               search=search, max_steps=2))
    assert res and res.get("ai_judge_failed") is True
    assert res.get("panel") is None


def test_judge_grounds_the_prompt_in_the_ownership_skill():
    ident = _identity()
    sys = aj._build_system(ident, "x.com", {})
    assert "Ownership Attribution" in sys              # SKILL.md is prepended
    assert "Registrar" in sys and "passive" in sys.lower()


# ── AI becomes the PRIMARY verdict through verify_domain ───────────────────────
def _rdap_redacted(d):
    async def _fn(_d):
        return {"domain": _d, "found": True, "source_server": "rdap.x",
                "contacts": {}, "nameservers": []}
    return _fn


async def _empty_whois(_d):
    return {"raw": "", "parsed": {}}


def test_ai_on_overrides_the_deterministic_verdict():
    # deterministic engine sees no checkable data (NEEDS_REVIEW); the AI judge says owned.
    async def invoke(prompt):
        if "out of actions" in prompt:
            return 'VERDICT {"verdict":"owned","confidence":0.8,"reason":"cert + rdap","sources":["u"]}'
        return 'VERDICT {"verdict":"owned","confidence":0.8,"reason":"cert + rdap","sources":["u"]}'

    async def fetch(url, forbid):
        return "[200] evidence"

    cand = asyncio.run(A.verify_domain(
        "hello.com", "Nordwave", ["nordwave.com"],
        rdap=_rdap_redacted("x"), whois=_empty_whois,
        ai=True, ai_invoke=invoke,
    ))
    # AI is primary: the shown verdict is the AI's mapped panel state...
    assert cand.verdict == "verified"
    # ...and the deterministic verdict is preserved for audit.
    assert cand.ai["rule_verdict"] == "needs_review"
    assert cand.ai["verdict"] == "owned"


def test_ai_off_by_default_leaves_rule_verdict():
    cand = asyncio.run(A.verify_domain("hello.com", "Nordwave", ["nordwave.com"],
                                       rdap=_rdap_redacted("x"), whois=_empty_whois))
    assert cand.ai is None
    assert cand.verdict == "needs_review"              # no checkable data, no AI → unchanged


def test_ai_failure_surfaces_marker_and_keeps_rule_verdict():
    # AI judge on, but the model dies → the deterministic verdict stands AND the failure is
    # surfaced on cand.ai so the panel can flag "AI produced no result" (not silent rules-only).
    async def invoke(_prompt):
        raise RuntimeError("model down")

    cand = asyncio.run(A.verify_domain(
        "hello.com", "Nordwave", ["nordwave.com"],
        rdap=_rdap_redacted("x"), whois=_empty_whois, ai=True, ai_invoke=invoke))
    assert cand.verdict == "needs_review"              # deterministic verdict preserved
    assert cand.ai and cand.ai.get("ai_judge_failed") is True
    assert cand.ai.get("rule_verdict") == "needs_review"
