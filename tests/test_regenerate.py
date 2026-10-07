"""AI Regenerate — one LLM pass tailors a host's scan commands. The model call is injected
(offline, deterministic). Safety is the point: every returned command must be in-scope, bad
tools are dropped, malformed replies never raise."""
from __future__ import annotations

import asyncio
import json

from src.osint.active_funnel.regenerate import build_prompt, regenerate_commands

# In-scope engagement scope (JSON string, as the endpoint passes it). app.acme.com matches.
_SCOPE = json.dumps({"domains": ["acme.com"]})

_CTX = {
    "host": "app.acme.com",
    "ip": "203.0.113.10",
    "url": "https://app.acme.com",
    "scheme": "https",
    "port": 443,
    "title": "Blog",
    "server": "nginx",
    "http_status": 200,
    "technologies": ["WordPress"],
    "open_ports": [{"port": 443, "service": "https"}],
    "shodan_cves": [],
}


def _invoke_returning(rows):
    """An invoke() that answers with model-shaped JSON for `rows` (prose around it, on purpose)."""
    async def invoke(prompt: str) -> str:
        return "sure, here:\n" + json.dumps(rows)
    return invoke


def _run(ctx, rows_or_invoke, scope_json=_SCOPE):
    invoke = rows_or_invoke if callable(rows_or_invoke) else _invoke_returning(rows_or_invoke)
    return asyncio.run(regenerate_commands(ctx, scope_json=scope_json, invoke=invoke))


# ── prompt ───────────────────────────────────────────────────────────────────────

def test_build_prompt_carries_host_and_rules():
    p = build_prompt(_CTX)
    assert "app.acme.com" in p
    assert "-tags" in p and "$()" in p          # nuclei-tag rule + no-chaining rule present
    assert "wpscan" in p                          # tech map rendered into the prompt


# ── happy path ─────────────────────────────────────────────────────────────────────

def test_happy_path_parses_generic_five_plus_tech():
    rows = [
        {"id": "nuclei", "tool": "nuclei",
         "command": "nuclei -u https://app.acme.com -tags wordpress,cve -timeout 8 -rate-limit 60",
         "note": "WordPress templates"},
        {"id": "ffuf", "tool": "ffuf",
         "command": "ffuf -u https://app.acme.com/FUZZ -w /usr/share/seclists/x.txt -mc 200 -t 40"},
        {"id": "feroxbuster", "tool": "feroxbuster",
         "command": "feroxbuster -u https://app.acme.com -w /usr/share/seclists/x.txt -d 2"},
        {"id": "nikto", "tool": "nikto", "command": "nikto -h app.acme.com -port 443 -ssl"},
        {"id": "nmap", "tool": "nmap", "command": "nmap -Pn -sV -T4 --top-ports 200 app.acme.com"},
        {"id": "tech", "tool": "wpscan",
         "command": "wpscan --url https://app.acme.com --enumerate vp,vt,u --random-user-agent"},
    ]
    res = _run(_CTX, rows)
    assert "error" not in res
    ids = [c["id"] for c in res["commands"]]
    assert ids == ["nuclei", "ffuf", "feroxbuster", "nikto", "nmap", "tech"]
    assert res["commands"][0]["note"] == "WordPress templates"
    # every returned command targets the in-scope host
    assert all("app.acme.com" in c["command"] for c in res["commands"])


def test_duplicate_slot_keeps_first_only():
    rows = [
        {"id": "nmap", "tool": "nmap", "command": "nmap -Pn -sV app.acme.com"},
        {"id": "nmap", "tool": "nmap", "command": "nmap -A app.acme.com"},   # dropped (dup slot)
    ]
    res = _run(_CTX, rows)
    nmaps = [c for c in res["commands"] if c["id"] == "nmap"]
    assert len(nmaps) == 1
    assert nmaps[0]["command"] == "nmap -Pn -sV app.acme.com"


# ── safety: scope gate ─────────────────────────────────────────────────────────────

def test_out_of_scope_command_is_dropped():
    rows = [
        {"id": "nuclei", "tool": "nuclei", "command": "nuclei -u https://app.acme.com -tags cve"},
        {"id": "ffuf", "tool": "ffuf",
         "command": "ffuf -u https://evil-attacker.com/FUZZ -w /usr/share/seclists/x.txt -mc 200"},
    ]
    res = _run(_CTX, rows)
    assert "error" not in res
    assert len(res["commands"]) == 1
    assert res["commands"][0]["id"] == "nuclei"
    assert all("evil-attacker.com" not in c["command"] for c in res["commands"])


# ── safety: tool allow-set ─────────────────────────────────────────────────────────

def test_disallowed_tool_is_dropped():
    rows = [
        {"id": "nmap", "tool": "rm", "command": "rm -rf /tmp/x"},          # not in allow-set
        {"id": "nuclei", "tool": "nuclei", "command": "nuclei -u https://app.acme.com -tags cve"},
    ]
    res = _run(_CTX, rows)
    ids = [c["id"] for c in res["commands"]]
    assert ids == ["nuclei"]
    assert all(not c["command"].startswith("rm") for c in res["commands"])


# ── robustness: never raise ────────────────────────────────────────────────────────

def test_malformed_json_returns_error_dict():
    async def junk(prompt: str) -> str:
        return "the model refused and wrote prose only"      # no JSON array at all
    res = asyncio.run(regenerate_commands(_CTX, scope_json=_SCOPE, invoke=junk))
    assert res["commands"] == []
    assert "error" in res


def test_invoke_exception_becomes_error_dict_not_raise():
    async def boom(prompt: str) -> str:
        raise RuntimeError("model timed out")
    res = asyncio.run(regenerate_commands(_CTX, scope_json=_SCOPE, invoke=boom))
    assert res["commands"] == []
    assert "model timed out" in res["error"]


# ── per-command regenerate (the panel's per-row ✦ button) ──────────────────────────

def _run_only(ctx, rows_or_invoke, only, current=None, scope_json=_SCOPE):
    invoke = rows_or_invoke if callable(rows_or_invoke) else _invoke_returning(rows_or_invoke)
    return asyncio.run(regenerate_commands(ctx, scope_json=scope_json, only=only,
                                           current=current, invoke=invoke))


def test_single_command_prompt_is_focused_and_seeds_current():
    p = build_prompt(_CTX, only="nikto", current="nikto -h app.acme.com -port 443 -ssl")
    assert "nikto" in p and "app.acme.com" in p
    assert "current command" in p.lower()                      # the operator's text is seeded in
    assert "SINGLE object" in p                                 # asks for exactly one command
    # focused on nikto — it does NOT enumerate the other tools' roles like the full-set prompt does
    assert "fast flat content discovery" not in p              # (ffuf's role bullet, full-prompt only)


def test_single_command_returns_exactly_one():
    rows = [{"id": "nikto", "tool": "nikto", "command": "nikto -h app.acme.com -port 443 -ssl -Tuning 123"}]
    res = _run_only(_CTX, rows, only="nikto")
    assert "error" not in res
    assert len(res["commands"]) == 1
    assert res["commands"][0]["id"] == "nikto"
    assert "app.acme.com" in res["commands"][0]["command"]


def test_only_forces_the_requested_slot():
    # Even if the model mislabels the row, `only` pins the slot so it lands in the right row.
    rows = [{"id": "nuclei", "tool": "wpscan",
             "command": "wpscan --url https://app.acme.com --enumerate vp,vt,u"}]
    res = _run_only(_CTX, rows, only="tech")
    assert len(res["commands"]) == 1
    assert res["commands"][0]["id"] == "tech"
    assert res["commands"][0]["tool"] == "wpscan"


def test_useragent_flag_is_stripped_so_scope_gate_keeps_it():
    # A model-added UA whose Chrome version (124.0.0.0) would otherwise be read as an out-of-scope
    # IP by the scope gate and silently drop the command. It must be stripped and the command kept.
    rows = [{"id": "nikto", "tool": "nikto",
             "command": 'nikto -h app.acme.com -port 443 -ssl '
                        '-useragent "Mozilla/5.0 Chrome/124.0.0.0 Safari/537.36"'}]
    res = _run_only(_CTX, rows, only="nikto")
    assert len(res["commands"]) == 1                        # survived (not scope-dropped)
    cmd = res["commands"][0]["command"]
    assert "-useragent" not in cmd and "124.0.0.0" not in cmd
    assert "app.acme.com" in cmd


def test_nikto_server_flag_is_stripped():
    # nikto has NO `-server` option (its target is -h/-host); the model sometimes invents
    # `-server <detected server>` and nikto then aborts the whole run. It must be stripped while
    # the real -h target survives and the command stays in-scope.
    rows = [{"id": "nikto", "tool": "nikto",
             "command": "nikto -h app.acme.com -port 443 -ssl -server nginx -Tuning 123bde"}]
    res = _run_only(_CTX, rows, only="nikto")
    assert len(res["commands"]) == 1                        # survived
    cmd = res["commands"][0]["command"]
    assert "-server" not in cmd                              # hallucinated flag gone
    assert "app.acme.com" in cmd and "-h " in cmd           # real target intact
    assert "-ssl" in cmd and "-Tuning 123bde" in cmd        # neighbouring real flags untouched


def test_header_useragent_flag_is_stripped():
    rows = [{"id": "nuclei", "tool": "nuclei",
             "command": 'nuclei -u https://app.acme.com -tags cve -H "User-Agent: Mozilla/5.0 Chrome/124.0.0.0"'}]
    res = _run_only(_CTX, rows, only="nuclei")
    assert len(res["commands"]) == 1
    assert "User-Agent" not in res["commands"][0]["command"]


def test_unknown_slot_falls_back_to_full_regen():
    # An invalid `only` is ignored → the whole set is regenerated (not a single command).
    rows = [
        {"id": "nuclei", "tool": "nuclei", "command": "nuclei -u https://app.acme.com -tags cve"},
        {"id": "nmap", "tool": "nmap", "command": "nmap -Pn -sV app.acme.com"},
    ]
    res = _run_only(_CTX, rows, only="bogus")
    assert len(res["commands"]) == 2


def test_error_from_provider_is_redacted():
    # regenerate_commands NEVER raises; a provider auth error (key embedded in the URL)
    # is captured into result["error"] and must be masked there, since the route surfaces
    # result["error"] straight to the client.
    async def _boom(prompt: str) -> str:
        raise RuntimeError(
            "401 for url https://generativelanguage.googleapis.com/v1?key=AIzaSyLEAK999")

    res = _run(_CTX, _boom)
    assert "error" in res
    assert "AIzaSyLEAK999" not in res["error"]   # key gone
    assert "key=***" in res["error"]             # masked, context kept
