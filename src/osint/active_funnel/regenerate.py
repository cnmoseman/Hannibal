"""AI "Regenerate" pass for the per-host Active-tab scan panel.

Given ONE host's compact context (see host_scan.node_context), a single LLM pass rewrites the
generic scan commands (nuclei / ffuf / feroxbuster / nikto / nmap + one tech-based bonus) into
strings TAILORED to that host — the right nuclei tags for its stack, a wordlist that fits its
tech, the standalone tool that matches its CMS. It is a convenience over the deterministic
templates in host_scan.build_commands, never a replacement: every command the model returns is
linted (advisory) and scope-gated (hard drop) before it can reach the operator, so the AI can
never surface a hallucinated-flag or out-of-scope command.

Mirrors src/osint/active_funnel/typer.py: an injectable `invoke` (default wraps
get_chat_model().ainvoke) keeps the pass unit-testable offline, the model reply is parsed
tolerantly, and the whole thing NEVER raises — any failure returns {"error": ..., "commands": []}.
"""
from __future__ import annotations

import asyncio
import json
import re
from typing import Awaitable, Callable, Optional

from src.osint.active import tech_to_nuclei_tags
from src.osint.active_funnel.host_scan import TECH_TOOL
from src.osint.wordlists import select_wordlist, wordlist_summary

Invoke = Callable[[str], Awaitable[str]]

# The id slots the panel renders — the generic five keyed by tool name, plus one tech bonus.
_GENERIC_IDS = ("nuclei", "ffuf", "feroxbuster", "nikto", "nmap")
_VALID_IDS = frozenset(_GENERIC_IDS + ("tech",))
# Only these tools may be returned; anything else (a shell built-in, an unknown binary) is dropped.
_ALLOWED_TOOLS = frozenset(_GENERIC_IDS + ("wpscan", "droopescan", "moodlescan"))

_PROMPT = """You are assisting an AUTHORIZED, in-scope security assessment. Rewrite a fixed set \
of generic web-scan commands so each one is TAILORED to the SINGLE host described below, using \
ONLY the signals provided. Do not invent hosts, ports, paths, or technologies.

Produce one command for each of these tools, plus at most one tech-based bonus:
- nuclei  — template vuln/exposure scan. Use `-tags <tags>` (NEVER `-t`/`-templates`). \
Recommended tags for this host: {nuclei_tags}
- ffuf    — fast flat content discovery against {url}/FUZZ
- feroxbuster — recursive content discovery against {url}
- nikto   — web-server misconfig / dangerous files. Target with `-h <host>` and `-port <port>` \
(add `-ssl` for https). Valid flags ONLY: -h/-host, -port, -ssl, -Tuning, -maxtime, -Display, \
-timeout, -useragent, -vhost, -output/-Format. nikto has NO `-server` flag — never emit one.
- nmap    — service/version detection
- tech    — ONE stack-specific tool when the host's tech matches this map (else omit it):
{tech_map}

Wordlists — for any -w/--wordlist flag you MUST use one of these EXACT installed paths:
{wordlists}

HARD RULES (a command that breaks any of these will be discarded):
- Target the real host/url shown in the context; substitute it literally.
- Exactly ONE command per line. NO shell chaining or substitution: no ; && || | backticks $().
- No <placeholders>, {{braces}}, or TARGET_IP-style stand-ins — every value must be concrete.
- nuclei uses `-tags`, never `-t`. Do not combine `-t` with `-tags`.
- nikto's target is `-h`/`-host` — there is NO `-server` option; passing it aborts the scan. \
Emit only real nikto flags.
- Do NOT add a User-Agent flag (-useragent, -H "User-Agent: ...", feroxbuster -a). The platform \
injects a rotating browser UA automatically; a UA string is redundant and its version number is \
mis-read as an out-of-scope IP.

Return ONLY a JSON array — one object per command, no prose:
[{{"id": "<nuclei|ffuf|feroxbuster|nikto|nmap|tech>", "tool": "<binary>", \
"command": "<full command line>", "note": "<short why, optional>"}}]

Host context:
{context}"""


# Single-command variant — the panel's per-row ✦ button regenerates ONE tool at a time. Asking
# the model for just that command (instead of all six) is what makes a per-row regenerate fast.
_PROMPT_ONE = """You are assisting an AUTHORIZED, in-scope security assessment. Rewrite ONE \
web-scan command so it is TAILORED to the SINGLE host described below, using ONLY the signals \
provided. Do not invent hosts, ports, paths, or technologies.

Tool to produce:
{tool_hint}
{current_hint}Wordlists — for any -w/--wordlist flag you MUST use one of these EXACT installed paths:
{wordlists}

HARD RULES (a command that breaks any of these will be discarded):
- Target the real host/url shown in the context; substitute it literally.
- Exactly ONE command on ONE line. NO shell chaining or substitution: no ; && || | backticks $().
- No <placeholders>, {{braces}}, or TARGET_IP-style stand-ins — every value must be concrete.
- nuclei uses `-tags`, never `-t`.
- nikto's target is `-h`/`-host` — there is NO `-server` option; passing it aborts the scan.
- Do NOT add a User-Agent flag (-useragent, -H "User-Agent: ...", feroxbuster -a). The platform \
injects a rotating browser UA automatically; a UA string is redundant and its version number is \
mis-read as an out-of-scope IP.

Return ONLY a JSON array with a SINGLE object, no prose:
[{{"id": "{slot}", "tool": "<binary>", "command": "<full command line>", "note": "<short why, optional>"}}]

Host context:
{context}"""


def _tech_map_hint() -> str:
    """The tech -> tool bonus map, rendered for the prompt so the model picks the same standalone
    tool the deterministic path would (wordpress -> wpscan, drupal -> droopescan, ...)."""
    return "\n".join(f"  - {kw}: {tool}" for kw, tool, _tmpl in TECH_TOOL)


def _tool_hint(slot: str, ctx: dict) -> str:
    """One tool's role line for the single-command prompt (mirrors the bullets in _PROMPT)."""
    url = ctx.get("url") or f"https://{ctx.get('host', '')}"
    tags = (",".join(tech_to_nuclei_tags(ctx.get("technologies") or [], ctx.get("server") or ""))
            or "exposure,misconfig,cve")
    return {
        "nuclei": f"nuclei — template vuln/exposure scan. Use `-tags <tags>` (NEVER `-t`). "
                  f"Recommended tags for this host: {tags}",
        "ffuf": f"ffuf — fast flat content discovery against {url}/FUZZ",
        "feroxbuster": f"feroxbuster — recursive content discovery against {url}",
        "nikto": "nikto — web-server misconfig / dangerous files. Target with `-h <host>` and "
                 "`-port <port>` (add `-ssl` for https). nikto has NO `-server` flag — never emit one.",
        "nmap": "nmap — service/version detection",
        "tech": "ONE stack-specific tool that matches this host's tech (else fall back to a "
                "tech-tagged nuclei run):\n" + _tech_map_hint(),
    }.get(slot, "nuclei — template vuln/exposure scan. Use `-tags <tags>`.")


def build_prompt(ctx: dict, *, only: Optional[str] = None, current: Optional[str] = None) -> str:
    technologies = ctx.get("technologies") or []
    server = ctx.get("server") or ""
    tags = ",".join(tech_to_nuclei_tags(technologies, server)) or "exposure,misconfig,cve"
    if only:
        cur = (current or "").strip()
        current_hint = (f"The operator's current command (improve / tailor it, keep its intent): "
                        f"{cur}\n") if cur else ""
        # The wordlist grounding only matters for the -w tools; omit it elsewhere to keep the
        # single-command prompt tight (and faster).
        wordlists = wordlist_summary() if only in ("ffuf", "feroxbuster") else "(not applicable)"
        return _PROMPT_ONE.format(
            tool_hint=_tool_hint(only, ctx),
            current_hint=current_hint,
            wordlists=wordlists,
            slot=only,
            context=json.dumps(ctx, ensure_ascii=False),
        )
    return _PROMPT.format(
        nuclei_tags=tags,
        url=ctx.get("url") or f"https://{ctx.get('host', '')}",
        tech_map=_tech_map_hint(),
        wordlists=wordlist_summary(),
        context=json.dumps(ctx, ensure_ascii=False),
    )


# First `-w <path>` / `-w=<path>` in a content-discovery command — the token we may rewrite.
_WORDLIST_ARG = re.compile(r"(-w(?:=|\s+))(\S+)")


def _fix_wordlist(command: str, tool: str, technologies) -> str:
    """Force the -w path on ffuf/feroxbuster to the wordlist we KNOW is installed for this stack,
    whenever the model emitted a different (and possibly non-existent) path. Leaves the command
    untouched when no installed list resolves — the linter then flags a truly missing path."""
    if tool not in ("ffuf", "feroxbuster"):
        return command
    real = select_wordlist(technologies)
    if not real:
        return command
    m = _WORDLIST_ARG.search(command)
    if not m:
        return command
    emitted = m.group(2).split(":", 1)[0]          # ffuf allows /path/list.txt:KEYWORD
    if emitted == real:
        return command
    return command[:m.start(2)] + real + command[m.end(2):]


# User-Agent flags the model sometimes adds despite the prompt rule. Stripped before scope-check
# because (a) the executor injects a rotating browser UA anyway, and (b) a UA's Chrome version
# (e.g. .../124.0.0.0) is otherwise extracted as an out-of-scope IP and silently drops the command.
_UA_FLAGS = re.compile(
    r"""\s+(?:-useragent|--?user-agent)\s+(?:"[^"]*"|'[^']*'|\S+)"""
    r"""|\s+-H\s+(?:"User-Agent:[^"]*"|'User-Agent:[^']*')""",
    re.IGNORECASE,
)
_FEROX_UA = re.compile(r"""\s+-a\s+(?:"[^"]*"|'[^']*')""")


def _strip_ua(command: str, tool: str) -> str:
    """Remove any User-Agent flag the model added (the executor injects one; a UA version string
    is mis-read as an out-of-scope IP by the scope gate)."""
    out = _UA_FLAGS.sub("", command)
    if tool == "feroxbuster":
        out = _FEROX_UA.sub("", out)
    return out.strip()


# nikto has NO `-server` option — its target is -h/-host/-url, ports are -port, and the Server
# header is auto-detected. The model nonetheless invents `-server <value>` (e.g. the detected
# "Apache"/"nginx"); nikto then aborts the whole run ("-server not in the file"). Strip it before
# scope-check. The value never legitimately starts with '-', so we require the value token to be
# non-flag-like — that keeps the pattern from swallowing the next real flag (e.g. `-server -ssl`).
_NIKTO_SERVER = re.compile(
    r"""\s+-server(?:=\S+|\s+(?:"[^"]*"|'[^']*'|[^\s-]\S*))?""",
    re.IGNORECASE,
)


def _strip_nikto_server(command: str, tool: str) -> str:
    """Drop a hallucinated nikto `-server <value>` flag (no such option exists; nikto rejects it).
    Only touches nikto commands; the real target stays in -h/-host/-url/-port."""
    if tool != "nikto":
        return command
    return _NIKTO_SERVER.sub("", command).strip()


def _row_id(raw_id, tool: str) -> str:
    """Normalize the slot id: trust a valid id from the model (so a tech-based nuclei run keeps
    id='tech' instead of colliding with the generic nuclei row), else derive it from the tool."""
    rid = str(raw_id or "").strip().lower()
    if rid in _VALID_IDS:
        return rid
    return tool if tool in _GENERIC_IDS else "tech"


def _scope_dict(scope_json) -> dict:
    """Accept the engagement scope as a JSON string (the endpoint's form) or an already-parsed
    dict; anything unusable becomes {} (which the scope gate treats as 'nothing authorized')."""
    if isinstance(scope_json, dict):
        return scope_json
    if isinstance(scope_json, str) and scope_json.strip():
        try:
            parsed = json.loads(scope_json)
            return parsed if isinstance(parsed, dict) else {}
        except (ValueError, TypeError):
            return {}
    return {}


def _parse(text: str) -> Optional[list]:
    """Slice the JSON array out of the reply (tolerating prose around it). None = not valid JSON."""
    try:
        arr = json.loads(text[text.index("["):text.rindex("]") + 1])
    except (ValueError, TypeError):
        return None
    return arr if isinstance(arr, list) else None


def _build_result(text: str, ctx: dict, scope_json, only: Optional[str] = None) -> dict:
    """Validate the model's rows into the panel's command list. Each surviving row is linted
    (advisory warnings) and scope-gated (out-of-scope = dropped). One command per id slot. When
    `only` is set (per-row regenerate), every row is forced into that slot and the first valid
    command wins."""
    from src.safeguards.command_lint import lint_command
    from src.safeguards.scope_gate import check_scope

    arr = _parse(text)
    if arr is None:
        return {"error": "model did not return a JSON array", "commands": []}

    scope = _scope_dict(scope_json)
    technologies = ctx.get("technologies") or []
    commands: list[dict] = []
    seen: set[str] = set()
    for o in arr:
        if not isinstance(o, dict):
            continue
        tool = str(o.get("tool") or "").strip().lower()
        command = str(o.get("command") or "").strip()
        if tool not in _ALLOWED_TOOLS or not command:
            continue
        # Per-row regenerate: the request already fixes the slot, so trust it over the model's id.
        slot = only if only else _row_id(o.get("id"), tool)
        if slot in seen:                                   # keep the first command per slot
            continue

        command = _fix_wordlist(command, tool, technologies)
        command = _strip_ua(command, tool)                 # UA is auto-injected; its version trips scope
        command = _strip_nikto_server(command, tool)       # nikto has no -server flag; it aborts on it

        # Hard gate: never surface a command whose target is outside authorized scope.
        try:
            if not check_scope(command, scope).allowed:
                continue
        except Exception:
            continue                                       # can't prove in-scope -> drop, fail safe

        # Advisory: attach linter issues (hallucinated flags, bad values) without blocking.
        try:
            warnings = lint_command(command)
        except Exception:
            warnings = []

        row: dict = {"id": slot, "tool": tool, "command": command}
        note = o.get("note")
        if isinstance(note, str) and note.strip():
            row["note"] = note.strip()[:200]
        if warnings:
            row["warnings"] = warnings
        commands.append(row)
        seen.add(slot)
        if only:                                           # single-command: first valid row wins
            break

    return {"commands": commands}


async def _default_invoke(prompt: str) -> str:
    from langchain_core.messages import HumanMessage
    from src.llm.provider import get_chat_model
    resp = await get_chat_model().ainvoke([HumanMessage(content=prompt)])
    return str(resp.content)


async def regenerate_commands(node_context: dict, *, scope_json: str = "",
                              only: Optional[str] = None, current: Optional[str] = None,
                              invoke: Optional[Invoke] = None) -> dict:
    """AI-tailor a host's scan commands. Returns {"commands": [{id, tool, command, note?,
    warnings?}]} — or {"error": str, "commands": []} on any failure (the call NEVER raises).

    `node_context` is host_scan.node_context() output. `scope_json` is the engagement's scope
    (JSON string or dict); every returned command is guaranteed in-scope. `invoke` is injectable
    for offline tests; the default drives the configured chat model.

    When `only` is a valid slot id (nuclei/ffuf/feroxbuster/nikto/nmap/tech) the pass asks the
    model for JUST that one command — the panel's per-row ✦ button — which returns fast; `current`
    is the operator's current text for that row, offered to the model as a seed. `only=None`
    regenerates the whole set."""
    invoke = invoke or _default_invoke
    ctx = node_context or {}
    only = only if only in _VALID_IDS else None            # ignore an unknown slot -> full regen
    prompt = build_prompt(ctx, only=only, current=current)

    try:
        from src.config import get_config
        timeout = get_config().execution.timeout_seconds or 90
    except Exception:
        timeout = 90

    try:
        text = await asyncio.wait_for(invoke(prompt), timeout=timeout)
        return _build_result(text, ctx, scope_json, only=only)
    except Exception as exc:
        # Redact at the source: this string is surfaced to the client via the route's
        # result["error"] branch, and a provider auth error can embed the API key
        # (e.g. Gemini `?key=…`). Masking here covers every downstream path at once.
        from src.safeguards.redact import redact_command
        return {"error": redact_command(str(exc))[:160], "commands": []}
