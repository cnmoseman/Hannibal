"""Command execution endpoints with scope gating and streaming."""
from __future__ import annotations

import heapq
import json
import os
import re
import shutil

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from typing import AsyncIterator, Optional

from src.config import get_config
from src.database import get_conn
from src.safeguards import sudo_session
from src.safeguards.executor import SUDO_REQUIRED_MARKER
from src.execution import get_execution_provider
from src.tools import registry as tool_registry

router = APIRouter(prefix="/api/commands", tags=["commands"])


# --- Cooked command console: U+001E-framed control markers (§4.1 of the console plan) ---
# The console UI needs a structured signal for how a run ended so an interruption is never
# mistaken for success. The shared executor keeps its own plain-text protocol (chat + autopilot
# depend on it), so this route WRAPS the executor generator and translates its terminal
# sentinels into framed markers, stripping the frame char from real output so a program can't
# forge one. Marker wire format mirrors frontend `console/shared/markers.ts`.
_RS = "\u001e"
_EXIT_CODE_RE = re.compile(r"\[exit code: (-?\d+)\]")


def _sanitize_output(text: str) -> str:
    """Strip the marker frame char from untrusted process output (anti-spoof)."""
    return text.replace(_RS, "") if _RS in text else text


def _frame_exit(code: Optional[int]) -> str:
    return f"{_RS}[EXIT] " + json.dumps({"code": code, "signal": None}) + "\n"


def _frame_blocked(reason: str) -> str:
    return f"{_RS}[BLOCKED_BY_POLICY] " + reason.replace("\n", " ") + "\n"


def _frame_elevation() -> str:
    return f"{_RS}[ELEVATION_REQUIRED]\n"


def _resolve_operator(agent_name: str) -> str:
    """Map the operator-tab default ('operator') or a blank to the CONFIGURED operator
    name (config.operator.name), so hand-run commands are stamped with the operator's real
    identity in the audit log. An explicit named agent (chat/autopilot) is kept as-is."""
    a = (agent_name or "").strip()
    if a and a != "operator":
        return a
    return (get_config().operator.name or "operator").strip() or "operator"


class RunCommandRequest(BaseModel):
    engagement_id: str
    command: str
    agent_name: str = "operator"
    rationale: str = ""
    # Operator's sudo password from the UI popup. Used in-memory only (fed to
    # `sudo -S` over stdin), cached briefly, never persisted or logged.
    sudo_password: Optional[str] = None


def _get_scope(engagement_id: str) -> dict:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT scope_json FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return json.loads(row["scope_json"])


_CAP = 1_000_000    # bound the output copy kept for funnel folding (shared by both routes)


def _provider_stream(*, command: str, engagement_id: str, agent_name: str, scope: dict,
                     sudo_password: Optional[str], rationale: Optional[str]):
    """The single place the executor is invoked for an operator-interactive run — timeout=0, so
    chat / Commands / Active scans are never auto-killed. Shared by /run and /console-run so the
    executor call arguments can't drift between them."""
    return get_execution_provider().stream_command(
        command=command,
        engagement_id=engagement_id,
        agent_name=agent_name,
        scope_json=scope,
        rationale=rationale,
        sudo_password=sudo_password,
        timeout=0,
    )


async def _fold_note(engagement_id: str, command: str, output: str) -> Optional[str]:
    """Fold a recognized terminal scan (nmap ports, nuclei/ffuf/feroxbuster/nikto findings) into
    its matching Active-funnel host, exactly as the per-host Scan panel does, so a scan run from
    the command terminal updates the host row. Best-effort — returns a note to append, or None,
    and never raises."""
    try:
        from src.osint.active_funnel.scan_enrich import fold_terminal_scan
        return await fold_terminal_scan(engagement_id, command, output)
    except Exception:
        return None


@router.post("/run")
async def run_command(req: RunCommandRequest):
    """Stream a command through scope gate + approval gate."""
    scope = _get_scope(req.engagement_id)

    async def event_stream():
        parts: list[str] = []
        total = 0
        async for chunk in _provider_stream(
            command=req.command,
            engagement_id=req.engagement_id,
            agent_name=_resolve_operator(req.agent_name),
            scope=scope,
            sudo_password=req.sudo_password,
            rationale=req.rationale or None,
        ):
            if total < _CAP:
                parts.append(chunk)
                total += len(chunk)
            yield chunk

        note = await _fold_note(req.engagement_id, req.command, "".join(parts))
        if note:
            yield note

    return StreamingResponse(event_stream(), media_type="text/plain")


def _translate_chunk(chunk: str, allow_control: bool) -> tuple[str, Optional[int]]:
    """Pure per-chunk translation of the executor's plain-text protocol into framed markers.

    Returns (text_to_forward, exit_code_or_None). The executor emits its terminal sentinels
    (`[SUDO_REQUIRED]`, `[BLOCKED] …`) PRE-EXECUTION — before any command output — so they are
    honored only while `allow_control` is set (no real output forwarded yet). This stops a tool
    that later prints a line beginning `[BLOCKED]`/`[SUDO_REQUIRED]` from spoofing an
    interruption or a fake sudo prompt. A normal chunk is sanitized (which also strips any
    child-injected U+001E frames) and scanned for the trailing `[exit code: N]` → framed EXIT."""
    # ACCEPTED RESIDUAL (review 2026-09-30, finding 5): `allow_control` is true for the FIRST
    # chunk, so a command whose very first output line starts with `[SUDO_REQUIRED]`/`[BLOCKED]`
    # is misclassified as an elevation prompt / policy block. There is no structural difference in
    # the executor's plain-text protocol between a real pre-execution sentinel and tool output
    # shaped like one. Impact is a whole-run misclassification, NOT just a cosmetic first line:
    # console_run sets interrupted=True on that framed chunk, so the trailing `_frame_exit(code)`
    # and the funnel fold-note are suppressed for the entire run and the entry shows as
    # policy-blocked with no completion marker. It is not a security bypass (nothing dangerous
    # runs that wouldn't otherwise), and a benign tool emitting these exact markers as its first
    # stdout bytes is rare. Closing it fully requires the shared executor to FRAME its own
    # sentinels, which chat + autopilot also consume — so this is accepted rather than fixed in
    # shared code. See project_console_review_fixes_pending.
    if allow_control and chunk.startswith(SUDO_REQUIRED_MARKER):
        return _frame_elevation(), None
    if allow_control and chunk.startswith("[BLOCKED]"):
        reason = chunk[len("[BLOCKED]"):].strip() or "blocked by policy"
        return _frame_blocked(reason), None
    m = _EXIT_CODE_RE.search(chunk)
    code = int(m.group(1)) if m else None
    return _sanitize_output(chunk), code


class ConsoleRunMeta(BaseModel):
    # Reserved for Phase-2 tiered-confirm; accepted but not yet honored server-side.
    approvalToken: Optional[str] = None
    # One-time elevation secret from the UI prompt; fed to the executor as the sudo password,
    # used in-memory only, never persisted or logged.
    elevationSecret: Optional[str] = None
    # How the run was submitted ("input"/"rerun"/"palette") — carried into the audit rationale.
    source: Optional[str] = None


class ConsoleRunRequest(BaseModel):
    projectId: str          # engagement id (the console calls an engagement a "project")
    command: str
    meta: Optional[ConsoleRunMeta] = None


@router.post("/console-run")
async def console_run(req: ConsoleRunRequest):
    """Cooked command console run: the existing scope-gated executor, with its terminal
    sentinels reframed as U+001E control markers so the console distinguishes a real
    completion (EXIT) from an interruption (ELEVATION_REQUIRED / BLOCKED_BY_POLICY)."""
    engagement_id = req.projectId
    scope = _get_scope(engagement_id)
    sudo_password = req.meta.elevationSecret if req.meta else None
    # Carry the client's submit-source into the executor's rationale so it lands in the audit log.
    source = (req.meta.source if req.meta else None) or ""
    rationale = f"console-run ({source})" if source else "console-run"

    async def event_stream() -> AsyncIterator[str]:
        code: Optional[int] = None
        interrupted = False       # elevation/blocked → executor returns, no EXIT
        allow_control = True      # control sentinels are honored only before real output starts
        parts: list[str] = []
        total = 0
        async for chunk in _provider_stream(
            command=req.command,
            engagement_id=engagement_id,
            agent_name=_resolve_operator("operator"),
            scope=scope,
            sudo_password=sudo_password,
            rationale=rationale,
        ):
            text, c = _translate_chunk(chunk, allow_control)
            if c is not None:
                code = c
            if text.startswith(f"{_RS}[ELEVATION_REQUIRED]") or text.startswith(f"{_RS}[BLOCKED_BY_POLICY]"):
                interrupted = True
                yield text
                continue
            allow_control = False   # real output has started; later sentinel-shaped lines are tool output
            if total < _CAP:
                parts.append(text)
                total += len(text)
            yield text

        if not interrupted:
            note = await _fold_note(engagement_id, req.command, "".join(parts))
            if note:
                yield _sanitize_output(note)
            yield _frame_exit(code)

    return StreamingResponse(event_stream(), media_type="text/plain")


@router.get("/sudo-status")
def sudo_status():
    """Whether a sudo password is currently cached, and seconds remaining."""
    return {"active": sudo_session.is_active(), "remaining": sudo_session.remaining()}


@router.post("/sudo-clear")
def sudo_clear():
    """Forget any cached sudo password immediately (operator 'lock')."""
    sudo_session.clear()
    return {"active": False, "remaining": 0}


@router.get("/tools")
def list_tools():
    """Return the current tool registry."""
    tools = tool_registry.list_tools()
    errors = tool_registry.get_errors()
    return {
        "tools": [t.model_dump() for t in tools],
        "errors": errors,
    }


class HasBinariesRequest(BaseModel):
    binaries: list[str]


@router.post("/has-binaries")
def has_binaries(req: HasBinariesRequest):
    """Return which of the given binary names are on the system PATH.

    Frontend uses this to decide whether a :::cmd block is runnable here.
    PowerShell cmdlets (Verb-Noun) are routed through `pwsh` — so we map
    those to checking for `pwsh` itself.
    """
    import re
    ps_verb_noun = re.compile(r"^[A-Z][a-z]+-[A-Z][A-Za-z]+")
    out: dict[str, bool] = {}
    for name in req.binaries:
        name = (name or "").strip()
        if not name:
            continue
        probe = "pwsh" if ps_verb_noun.match(name) else name
        out[name] = shutil.which(probe) is not None
    return {"available": out}


@router.get("/scope-check")
def scope_check(engagement_id: str, command: str):
    """Dry-run scope gate check without executing."""
    from src.safeguards.scope_gate import check_scope, extract_targets
    scope = _get_scope(engagement_id)
    result = check_scope(command, scope)
    targets = extract_targets(command)
    return {
        "allowed": result.allowed,
        "reason": result.reason,
        "blocked_targets": result.blocked_targets,
        "detected_targets": targets,
    }


_PATHS_CAP = 500        # max entries returned to the console's path completion
_MAX_SCAN = 20_000      # max directory entries examined per request (bounds per-keystroke work)


@router.get("/paths")
def list_paths(prefix: str = ""):
    """Read-only filesystem path completion for the console's argument completion (output
    files, wordlists, input paths). Lists the entries of the directory named by `prefix`,
    resolving an absolute path or one relative to the server's working directory, filtered
    by the trailing basename fragment.

    This is a listing convenience, not a new capability: every /api route sits behind the
    same auth gate as /console-run (full command execution), so anyone who can call this can
    already run `ls`. It only ever reads — never writes — and the result is capped."""
    if "\x00" in prefix or len(prefix) > 4096:
        return {"items": []}

    # Split the prefix into (directory to list, basename fragment to match). A trailing
    # separator — or an empty prefix — lists the directory itself with no fragment.
    if prefix.endswith(("/", os.sep)):
        base, frag = prefix, ""
    else:
        # dirname("")="" -> "." and basename("")="", so an empty prefix lists the working dir too.
        base, frag = os.path.dirname(prefix) or ".", os.path.basename(prefix)

    def _matches():
        # Yield a sort key (directories first, then case-insensitive name) plus the entry for
        # each match. A generator, so heapq.nsmallest below keeps only _PATHS_CAP rows in the
        # heap regardless of how large the directory is. The scan is bounded by _MAX_SCAN so a
        # keystroke against a huge directory (e.g. /usr/bin or a SecLists tree) can't become
        # unbounded O(N) work on the request thread; past that bound the listing is a best-effort
        # subset, which is fine for completion (the operator narrows it by typing more).
        with os.scandir(root) as entries:
            for scanned, entry in enumerate(entries):
                if scanned >= _MAX_SCAN:
                    break
                name = entry.name
                if frag:
                    # Case-sensitive match on purpose: host filesystem paths are case-sensitive,
                    # so a fragment must match the real entry name (the name.lower() in the sort
                    # key below only orders results, it does not loosen matching).
                    if not name.startswith(frag):
                        continue
                elif name.startswith("."):
                    continue   # hide dotfiles unless the fragment explicitly asks for them
                try:
                    is_dir = entry.is_dir()
                except OSError:
                    is_dir = False
                yield (not is_dir, name.lower(), name, is_dir)

    try:
        root = os.path.realpath(os.path.expanduser(base))
        if not os.path.isdir(root):
            return {"items": []}
        # nsmallest returns the first _PATHS_CAP entries by (dir-first, name) order while holding
        # only _PATHS_CAP rows. For a directory up to _MAX_SCAN entries this is the globally-first
        # set; beyond that the scan stops early (see _matches) and the result is a best-effort,
        # filesystem-order-dependent subset — an acceptable degradation for a completion aid.
        top = heapq.nsmallest(_PATHS_CAP, _matches())
    except (OSError, ValueError):
        return {"items": []}

    return {"items": [{"name": name, "dir": is_dir} for (_a, _b, name, is_dir) in top]}
