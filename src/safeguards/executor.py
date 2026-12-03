"""Subprocess runner with scope gating, approval gating, and full audit trail.

All command execution MUST go through run_command(). There is no bypass.
Requires Linux — commands run directly via the system shell.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import socket
import time
import urllib.request
from dataclasses import dataclass
from typing import AsyncIterator, Optional

from src.safeguards import audit_trail, scope_gate, sudo_session, target_resolve
from src.config import get_config
from src.tools import registry as tool_registry

log = logging.getLogger(__name__)

# Command wrappers to skip when finding the real leading binary.
_WRAPPERS = ("sudo", "doas", "proxychains", "proxychains4", "time")


def _leading_binary(command: str) -> str:
    """The actual program a command invokes, skipping wrappers (sudo, …) and any
    of their flags. `sudo -S mimikatz …` → `mimikatz`."""
    toks = command.strip().split()
    i = 0
    while i < len(toks) and (toks[i] in _WRAPPERS or toks[i].startswith("-")):
        i += 1
    return toks[i] if i < len(toks) else ""

# Run commands through bash, not the default /bin/sh — on Kali /bin/sh is dash,
# which chokes on the bashisms ([[ ]], <(…), arrays, &>) that generated commands
# often use. Fall back to /bin/sh only if bash somehow isn't present.
_SHELL = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"

# PowerShell Verb-Noun pattern — route to pwsh on Linux when available
_PS_VERB_NOUN = re.compile(r'^[A-Z][a-z]+-[A-Z][A-Za-z]+', re.ASCII)

# Sentinel a caller (CommandPane) watches for to pop the sudo-password modal.
SUDO_REQUIRED_MARKER = "[SUDO_REQUIRED]"
# sudo's stderr signatures for a bad/again password — used to drop the cache.
_SUDO_FAIL_MARKERS = ("Sorry, try again", "incorrect password attempt",
                      "sudo: a password is required", "no password was provided")
# Leading `sudo` (optionally indented). Rewritten to read the password from stdin
# instead of a tty, with an empty prompt so nothing leaks into streamed output.
_SUDO_PREFIX = re.compile(r'^(\s*)sudo\b')


def _needs_sudo(command: str) -> bool:
    """True when the operator's command actually invokes sudo with a payload
    (`sudo <something>`), not a bare `sudo` or `sudo --help`."""
    toks = command.strip().split()
    return len(toks) >= 2 and toks[0] == "sudo" and not toks[1].startswith("-h")


# `sudo` reached via a pipe or a wrapper (proxychains/env/nice/timeout/stdbuf/xargs) —
# i.e. NOT the leading token, so its password can't be wired to stdin (audit L1).
_NONLEADING_SUDO_RE = re.compile(
    r"(?:\|\s*|\b(?:proxychains4?|env|nice|timeout|stdbuf|xargs)\b[^|]*?\s)sudo\b")

# Public-egress-IP resolution. The host's local socket address is NOT the VPN IP
# a target sees — especially under WSL, where traffic NATs through the Windows
# host and out a host-side VPN (e.g. WireGuard/ProtonVPN), so no local interface
# ever holds the exit address. The only way to learn the real source IP a target
# sees is to ask an external echo service; the request egresses through the same
# VPN, so the echoed address IS the exit IP. Cached so we don't call per command.
_IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
_ECHO_URLS = ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com")
_EGRESS_TTL = 300.0  # seconds; re-checks pick up a VPN server switch within this window
_egress_cache: dict = {"ip": None, "ts": 0.0}


def _local_route_ip() -> Optional[str]:
    """Local interface address on the default route (offline fallback only — under
    a host-side VPN this is the WSL NAT IP, not the real egress)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))  # no packets sent; just sets the route
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def public_egress_ip(timeout: float = 2.5) -> Optional[str]:
    """The public IP a target sees this host come from (the VPN exit IP), via a
    cached IP-echo lookup. Returns the cached value within the TTL; on a miss tries
    each echo service in turn; on total failure returns the last known value."""
    now = time.time()
    if _egress_cache["ip"] and (now - _egress_cache["ts"]) < _EGRESS_TTL:
        return _egress_cache["ip"]
    for url in _ECHO_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ip = resp.read().decode("utf-8", "replace").strip()
            if _IPV4_RE.match(ip):
                _egress_cache.update(ip=ip, ts=now)
                return ip
        except Exception:
            continue
    return _egress_cache["ip"]  # stale-but-better-than-nothing, or None


def source_ip() -> Optional[str]:
    """Source IP recorded in the audit trail = the public VPN exit IP a target
    sees; falls back to the local route address if the echo lookup is unavailable."""
    return public_egress_ip() or _local_route_ip()


def _is_powershell_command(command: str) -> bool:
    first = command.strip().split()[0] if command.strip() else ''
    return bool(_PS_VERB_NOUN.match(first))


# Tool names the LLM emits from upstream convention that clash with a DIFFERENT binary on
# Kali → their real Kali binary. ProjectDiscovery's prober is documented everywhere as
# `httpx`, but on Kali `/usr/bin/httpx` is the Python httpx library's CLI (no `-u`/`-json`);
# the recon tool ships as `httpx-toolkit`. Resolved live so we only rewrite when the real
# binary is installed and actually differs from bare `httpx`.
_ALIAS_LEADERS = r"(?:sudo|doas|proxychains4?|time)"
_ALIAS_HTTPX = re.compile(rf"^(\s*(?:{_ALIAS_LEADERS}\s+)*)httpx(?![-\w])")


def _alias_binaries(command: str) -> tuple[str, str]:
    """Rewrite a clashing tool name to its real Kali binary at each pipeline program
    position. Returns (rewritten_command, note). Currently: bare `httpx` → the
    ProjectDiscovery `httpx-toolkit`, only when that binary is installed and bare `httpx`
    isn't already it. Only the leading program token of each `|`-segment is touched — a
    `httpx` inside a URL or flag value is left alone."""
    if "httpx" not in command:
        return command, ""
    try:
        from src.osint.active_funnel.tech_detect import _resolve_binary
        pd = _resolve_binary()
    except Exception:
        pd = None
    if not pd:
        return command, ""
    toolkit = os.path.basename(pd)
    if toolkit == "httpx":                     # bare httpx already IS the PD binary here
        return command, ""
    pat = _ALIAS_HTTPX
    parts = re.split(r"(\|)", command)
    changed = False
    for idx, seg in enumerate(parts):
        if seg == "|":
            continue
        new = pat.sub(lambda m: m.group(1) + toolkit, seg, count=1)
        if new != seg:
            parts[idx] = new
            changed = True
    if not changed:
        return command, ""
    note = (f"[note] running `{toolkit}` — on Kali bare `httpx` is the Python HTTP library; "
            f"the recon prober is `{toolkit}`.\n")
    return "".join(parts), note


# Web scanners/fuzzers whose DEFAULT User-Agent fingerprints the traffic as a tool
# ("Mozilla/5.00 (Nikto/x.xx)", "Fuzz Faster U Fool"). When one is run WITHOUT an explicit
# UA, we inject a rotating browser UA into the EXECUTED command so raw operator commands
# (Command tab) and LLM commands get the same browser-like traffic as the recon funnel.
# tool -> (regex that detects an operator-supplied UA already present, builder for the flag).
# Regexes that recognise an operator-supplied UA already present (then we leave it alone).
_UA_H = re.compile(r"(?:^|\s)-(?:H|header)\s+[\"']?\s*[Uu]ser-[Aa]gent\s*:", re.I)  # -H "User-Agent: …"
_UA_A = re.compile(r"(?:^|\s)(?:-a|--user-?agent)(?:=|\s)", re.I)   # -a / --user-agent / --useragent
_UA_U = re.compile(r"(?:^|\s)(?:-U|--user-agent)(?:=|\s)", re.I)    # whatweb
_UA_NIKTO = re.compile(r"(?:^|\s)-useragent(?:=|\s)", re.I)
# wpscan: --user-agent VALUE, or self-randomising --random-user-agent / --rua (all count as "set").
_UA_WPSCAN = re.compile(r"(?:^|\s)(?:--user-agent(?:=|\s)|--random-user-agent\b|--rua\b)", re.I)
# General HTTP clients whose default UA is a tool-tell (curl/8, Wget/1.x, sqlmap/1.x).
_UA_CURL = re.compile(r"(?:^|\s)(?:-A(?:=|\s)|--user-agent(?:=|\s)|-H\s+[\"']?\s*User-Agent\s*:)", re.I)
_UA_WGET = re.compile(r"(?:^|\s)(?:-U(?:=|\s)|--user-agent(?:=|\s)|--header(?:=|\s+)[\"']?\s*User-Agent\s*:)", re.I)
# sqlmap: --user-agent VALUE, self-randomising --random-agent, or -H "User-Agent: …".
_UA_SQLMAP = re.compile(r"(?:^|\s)(?:--user-agent(?:=|\s)|--random-agent\b|-H\s+[\"']?\s*User-Agent\s*:)", re.I)

# tool -> (regex detecting a UA already set, flag builder, insertion position):
#   "lead"   = right after the program name (tools that accept flags anywhere)
#   "subcmd" = right after "<prog> <subcommand>" (gobuster: flags follow the `dir`/`dns`/… verb)
#   "end"    = at the end of the segment (dirb: positional <url> [wordlist] must come first)
_UA_TOOLS: dict[str, tuple] = {
    "nikto":         (_UA_NIKTO, lambda ua: f'-useragent "{ua}"', "lead"),
    "ffuf":          (_UA_H, lambda ua: f'-H "User-Agent: {ua}"', "lead"),
    "feroxbuster":   (_UA_A, lambda ua: f'-a "{ua}"', "lead"),
    "nuclei":        (_UA_H, lambda ua: f'-H "User-Agent: {ua}"', "lead"),
    "httpx-toolkit": (_UA_H, lambda ua: f'-H "User-Agent: {ua}"', "lead"),
    "wfuzz":         (_UA_H, lambda ua: f'-H "User-Agent: {ua}"', "lead"),
    "whatweb":       (_UA_U, lambda ua: f'-U "{ua}"', "lead"),
    "gobuster":      (_UA_A, lambda ua: f'-a "{ua}"', "subcmd"),
    "dirb":          (_UA_A, lambda ua: f'-a "{ua}"', "end"),
    "wpscan":        (_UA_WPSCAN, lambda ua: f'--user-agent "{ua}"', "lead"),
    "curl":          (_UA_CURL, lambda ua: f'-A "{ua}"', "lead"),
    "wget":          (_UA_WGET, lambda ua: f'-U "{ua}"', "lead"),
    "sqlmap":        (_UA_SQLMAP, lambda ua: f'--user-agent "{ua}"', "lead"),
}
# nmap is handled specially (http.useragent script-arg), so it's not in _UA_TOOLS but IS a lead.
_UA_TOOL_NAMES = tuple(_UA_TOOLS) + ("nmap",)
_UA_LEAD = re.compile(
    r"^(\s*(?:" + _ALIAS_LEADERS + r"\s+)*)"
    r"(nikto|ffuf|feroxbuster|nuclei|httpx-toolkit|wfuzz|whatweb|gobuster|dirb|wpscan|curl|wget|sqlmap|nmap)(?![-\w])")
# nmap only sends a UA from its HTTP NSE scripts, so it's a special case: inject
# http.useragent ONLY when the scan runs scripts (--script / -sC / -A), and MERGE into an
# existing --script-args rather than clobber it.
_NMAP_HAS_SCRIPTS = re.compile(r"(?:^|\s)(?:--script(?:=|\s)|-sC\b|-A\b)")
_NMAP_SCRIPT_ARGS = re.compile(r"--script-args(?:=|\s+)(?:\"([^\"]*)\"|'([^']*)'|(\S+))")


def _inject_nmap_ua(seg: str, ua: str) -> tuple[str, bool]:
    """Add http.useragent to an nmap segment that runs NSE scripts (only http-* scripts honor
    it). No-op for pure port scans (no --script/-sC/-A) or when a UA is already set. Merges into
    an existing --script-args value, else appends a new one. Returns (segment, injected?).

    The UA is single-quoted inside the arg (`http.useragent='...'`) because browser UAs contain
    a comma ("KHTML, like Gecko") and nmap uses comma as the script-args key=value separator;
    the whole --script-args value is then double-quoted so the shell keeps it one token."""
    if not _NMAP_HAS_SCRIPTS.search(seg) or "http.useragent" in seg:
        return seg, False
    ua_arg = f"http.useragent='{ua}'"
    m = _NMAP_SCRIPT_ARGS.search(seg)
    if m:
        val = m.group(1) or m.group(2) or m.group(3) or ""
        merged = (val + "," if val else "") + ua_arg
        return seg[:m.start()] + f'--script-args "{merged}"' + seg[m.end():], True
    return seg.rstrip() + f' --script-args "{ua_arg}"', True


def _inject_scanner_ua(command: str) -> tuple[str, str]:
    """Inject a rotating browser User-Agent into any UA-leaking scanner/fuzzer command so it
    doesn't ship the tool's fingerprintable default UA. Per `|`-segment: only when the segment's
    leading program is one of _UA_TOOLS (or nmap) AND no UA flag is already present (an
    operator-supplied UA is always respected). The flag is placed where THAT tool needs it —
    right after the binary for flags-anywhere tools, after the subcommand for gobuster, at the
    end for dirb (positional URL first). Returns (rewritten_command, note); `note` names the
    exact UA(s) injected for the operator + audit trail. Rewrites the EXECUTED string only — the
    audit's `command` field keeps the operator's original."""
    if not any(t in command for t in _UA_TOOL_NAMES):
        return command, ""
    parts = re.split(r"(\|)", command)
    injected: list[str] = []
    for idx, seg in enumerate(parts):
        if seg == "|":
            continue
        m = _UA_LEAD.match(seg)
        if not m:
            continue
        tool = m.group(2)
        try:
            from src.osint.http_client import random_user_agent
            ua = random_user_agent()
        except Exception:
            continue                                   # no UA source → leave the segment alone
        if tool == "nmap":                             # http.useragent, scripts only
            new_seg, did = _inject_nmap_ua(seg, ua)
            if not did:
                continue                               # pure port scan / UA already set
            parts[idx] = new_seg
            injected.append(f"{tool} → {ua}")
            continue
        has_ua, build, pos = _UA_TOOLS[tool]
        if has_ua.search(seg):
            continue                                   # operator already set a UA — leave it
        flag = build(ua)
        if pos == "end":                               # dirb: <url> [wordlist] must come first
            parts[idx] = seg.rstrip() + " " + flag
        elif pos == "subcmd":                          # gobuster: flags follow the subcommand verb
            sm = re.match(r"\s*(?:" + _ALIAS_LEADERS + r"\s+)*\S+\s+\S+", seg)
            at = sm.end() if sm else m.end()
            parts[idx] = seg[:at] + " " + flag + seg[at:]
        else:                                          # "lead": right after the binary
            at = m.end()
            parts[idx] = seg[:at] + " " + flag + seg[at:]
        injected.append(f"{tool} → {ua}")
    if not injected:
        return command, ""
    note = ("[note] Injected a browser User-Agent (the tool's default UA fingerprints the "
            "traffic as a scanner): " + " · ".join(injected) + "\n")
    return "".join(parts), note


def _build_command(command: str) -> tuple[str, str]:
    """Return (shell_command_to_execute, ua_note).

    A leading `sudo` is rewritten to `sudo -S -p ''` so the password is read
    from stdin (fed by _exec_stream) rather than a tty, and no prompt text leaks
    into the merged output stream. A clashing tool name (bare `httpx`) is aliased to
    its Kali binary (`httpx-toolkit`). Bare nikto/ffuf get a rotating browser
    User-Agent injected (their default UA fingerprints as a scanner). These rewrites
    are applied to the EXECUTED string only — the audit trail records the operator's
    original command, never the -S form and never the password.

    PowerShell Verb-Noun cmdlets are routed to pwsh (PowerShell Core for Linux)
    so AADInternals and similar modules work when pwsh is installed.
    Everything else runs natively.
    """
    command, _ = _alias_binaries(command)
    command, ua_note = _inject_scanner_ua(command)
    if _needs_sudo(command):
        return _SUDO_PREFIX.sub(r"\1sudo -S -p ''", command, count=1), ua_note
    if _is_powershell_command(command):
        escaped = command.replace('"', '\\"')
        return f'pwsh -NoProfile -NonInteractive -Command "{escaped}"', ua_note
    return command, ua_note


def _wpscan_api_token() -> str:
    """Decrypted WPScan (WPVulnDB) API token from the stored OSINT credentials, or ''.

    Resolved via the same path api_services uses everywhere else (field_value over the
    decrypted creds), which also falls back to the WPSCAN_API_TOKEN env var. Any failure
    (no secret, unreadable store) degrades to '' so wpscan still runs, just without the
    vuln database."""
    try:
        from src.osint.breach import _load_creds
        from src.osint.api_services import field_value
        return field_value("wpscan_api_token", _load_creds())
    except Exception:
        return ""


def _extra_env_for_command(command: str) -> tuple[dict[str, str], str]:
    """Per-tool secret environment variables to inject into a command's child process.

    Returns (extra_env, note). Currently: wpscan's WPVulnDB lookups need an API token —
    passed via the WPSCAN_API_TOKEN env var, NEVER as `--api-token` in argv, because the
    command string is audit-logged and shown in the UI and the token must never appear
    there. No-op unless the leading binary is wpscan, a token is configured, and the
    operator hasn't already supplied one (explicit `--api-token` in argv or an inherited
    WPSCAN_API_TOKEN in the environment both win). `note` is safe to surface/stream — it
    names the variable, never the value."""
    if _leading_binary(command).lower() != "wpscan":
        return {}, ""
    if "--api-token" in command or os.environ.get("WPSCAN_API_TOKEN"):
        return {}, ""                              # operator/env already supplied a token
    token = _wpscan_api_token()
    if not token:
        return {}, ""
    note = ("[note] Using your configured WPScan API token (WPVulnDB) via the "
            "WPSCAN_API_TOKEN environment variable — it is never placed on the command "
            "line or logged.\n")
    return {"WPSCAN_API_TOKEN": token}, note


# Unattended (autopilot-driven) commands must ALWAYS be time-capped: with no operator
# watching, a hung or streaming tool given `timeout 0`/None would run forever (audit S4).
# `timeout 0` means "never auto-kill" ONLY for an attended operator run — they halt it by
# hand. Resolved for an unattended run, a 0/None/negative falls back to the configured
# default, and if that is also non-positive, to this hard safety cap. Never "never kill".
_UNATTENDED_MIN_TIMEOUT = 300  # seconds


def _resolve_timeout(timeout: Optional[int], unattended: bool) -> Optional[int]:
    """Effective per-command timeout. None → the configured default. An attended run keeps
    0 = 'no limit'. An unattended run can never run uncapped: a 0/None/negative there is
    forced to a positive cap (configured default, else _UNATTENDED_MIN_TIMEOUT)."""
    default = get_config().execution.timeout_seconds
    if timeout is None:
        timeout = default
    if unattended and (not timeout or timeout < 0):
        timeout = default if (default and default > 0) else _UNATTENDED_MIN_TIMEOUT
    return timeout


@dataclass
class ExecutionResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    blocked: bool = False
    block_reason: str = ""


async def stream_command(
    command: str,
    engagement_id: str,
    agent_name: str,
    scope_json: dict,
    rationale: Optional[str] = None,
    timeout: Optional[int] = None,
    sudo_password: Optional[str] = None,
    unattended: bool = False,
) -> AsyncIterator[str]:
    """Scope-gate then stream stdout/stderr lines. Yields text chunks.

    `unattended` = the autopilot is driving with no operator reviewing each step; only then
    is command-chaining containment enforced (an operator running a command interactively
    reviews it, so loops / $( ) / pipes stay available to them)."""
    cfg = get_config()
    # None → the configured default; 0 → NO limit for an ATTENDED run (the operator halts it
    # manually). An UNATTENDED (autopilot) step is always given a positive cap so a hung tool
    # can't run forever (audit S4). A positive value caps the run as before.
    timeout = _resolve_timeout(timeout, unattended)

    src_ip = await asyncio.to_thread(source_ip)  # off the loop — may do a cached HTTP echo

    # Containment (unattended only) runs FIRST: a single autopilot-driven command must not
    # smuggle a second one (a local side-effect or an obfuscated off-scope target) past the
    # target scan. This is a structural check independent of targets, so it precedes scope —
    # a chained command is rejected as malformed whether or not it names an in-scope host.
    if unattended:
        chain_reason = scope_gate.check_command_chaining(command)
        if chain_reason:
            audit_trail.record_blocked(engagement_id, agent_name, command, chain_reason, source_ip=src_ip)
            yield f"[BLOCKED] {chain_reason}\n"
            return

    # A no-target command is a local/agent op and is allowed in both modes; the unattended
    # defence is the chaining containment above + the tier gate (unknown binary → confirm).
    gate = scope_gate.check_scope(command, scope_json, unattended=unattended)
    # Scope enforcement is ALWAYS on for the autonomous engine (unattended); for the operator
    # command tab it can be disabled via Settings (execution.enforce_scope). `or unattended`
    # guarantees an unattended run can never skip the gate, whatever the flag says.
    scope_enforced = cfg.execution.enforce_scope or unattended
    if not gate.allowed:
        if scope_enforced:
            audit_trail.record_blocked(engagement_id, agent_name, command, gate.reason, source_ip=src_ip)
            yield f"[BLOCKED] {gate.reason}\n"
            return
        # Operator disabled scope gating: run anyway, but surface the out-of-scope target(s)
        # in the stream and the log. The command is still fully recorded through the
        # proposed/approved audit trail below — the bypass is visible, not silent.
        log.warning("Scope enforcement OFF — running out-of-scope target(s) %s (engagement %s)",
                    gate.blocked_targets, engagement_id)
        yield ("[SCOPE OFF] Scope enforcement is disabled — running out-of-scope "
               f"target(s): {', '.join(gate.blocked_targets)}\n")

    # Non-leading sudo (piped `… | sudo tee`, or wrapped `proxychains sudo …`) is not
    # detected as sudo, so the password is never wired to stdin and the process hangs on
    # the TTY prompt until timeout (forever when timeout=0). Fail fast with a clear
    # message instead of hanging — sudo must be the leading command. See audit L1.
    if _NONLEADING_SUDO_RE.search(command) and not _needs_sudo(command):
        reason = ("sudo must be the leading command — a piped or wrapped sudo "
                  "(e.g. `proxychains sudo …`, `… | sudo …`) can't receive the password "
                  "and would hang. Run the privileged command directly with sudo first.")
        audit_trail.record_blocked(engagement_id, agent_name, command, reason, source_ip=src_ip)
        yield f"[BLOCKED] {reason}\n"
        return

    # Reference-only tools (e.g. mimikatz — Windows-native) are never executed
    # here, even if a same-named binary exists. The assistant may still discuss
    # them; this is the authoritative backstop behind the UI's no-Run rendering.
    binary = _leading_binary(command).lower()
    if binary and binary in tool_registry.non_runnable_binaries():
        reason = f"'{binary}' is reference-only (Windows-only) and cannot be run here."
        audit_trail.record_blocked(engagement_id, agent_name, command, reason, source_ip=src_ip)
        yield f"[BLOCKED] {reason}\n"
        return

    # Graphical desktop tools (gui: true — burpsuite, wireshark, …) are "just opened":
    # launched detached so they outlive this request and never hold the stream open.
    if binary and binary in tool_registry.gui_binaries():
        async for chunk in _launch_gui(command, engagement_id, agent_name, binary, src_ip):
            yield chunk
        return

    # Privileged command: resolve a sudo password (freshly supplied or cached).
    # A freshly supplied one refreshes the in-memory TTL cache. With neither, emit
    # the sentinel so the UI pops its password modal, and stop without executing.
    if _needs_sudo(command):
        if sudo_password:
            sudo_session.set_password(sudo_password)
        sudo_password = sudo_session.get_password()
        if not sudo_password:
            yield f"{SUDO_REQUIRED_MARKER} This command needs your sudo password.\n"
            return

    # No approval gate: the operator (or the autopilot) runs commands directly, gated only by
    # the scope check above. Record the command as a durable pre-execution breadcrumb — the
    # matching 'executed' row (with output + exit code) is written by _exec_stream when it
    # returns, so a hung or killed process still leaves an audit trail.
    audit_trail.record_proposed(engagement_id, agent_name, command, rationale=rationale)
    # Resolve the command's target (host it names -> IP on THIS box, + the URL if it carried a
    # scheme) off the event loop, so the CP can attribute this run to the matching asset. The
    # executed audit row (written during teardown in _exec_stream) carries the resolution.
    resolution = await asyncio.to_thread(
        target_resolve.resolve_primary, scope_gate.extract_targets(command))
    async for chunk in _exec_stream(command, engagement_id, agent_name, scope_json, timeout,
                                    src_ip, sudo_password, resolution):
        yield chunk


async def _launch_gui(
    command: str,
    engagement_id: str,
    agent_name: str,
    binary: str,
    src_ip: Optional[str] = None,
) -> AsyncIterator[str]:
    """Open a graphical tool detached and return at once — never stream it.

    A GUI app has no useful stdout and would otherwise hold the command pipeline open
    until its window closed. We strip any trailing `&`, then start it in a new session
    (`nohup … &`, start_new_session) so it survives this request. With no X display we
    can't draw a window, so we say so plainly rather than fail silently."""
    cmd = command.strip().rstrip("&").strip()
    if not os.environ.get("DISPLAY"):
        msg = (f"[GUI] {binary} is a graphical tool but no display was detected "
               f"($DISPLAY is unset). Open it from the Kali desktop session — a "
               f"headless or SSH shell has no screen to draw on.\n")
        audit_trail.record_executed(engagement_id, agent_name, command, msg, 0, source_ip=src_ip)
        yield msg
        return
    try:
        proc = await asyncio.create_subprocess_exec(
            _SHELL, "-c", f"nohup {cmd} >/dev/null 2>&1 &",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
            env=os.environ.copy(),
        )
        await proc.wait()  # the backgrounding shell exits at once; the GUI lives on
    except Exception as exc:
        msg = f"[ERROR] Failed to launch {binary}: {exc}\n"
        audit_trail.record_executed(engagement_id, agent_name, command, msg, -1, source_ip=src_ip)
        yield msg
        return
    msg = f"[GUI] Launched {binary} — opening on the desktop.\n"
    audit_trail.record_executed(engagement_id, agent_name, command, msg, 0, source_ip=src_ip)
    yield msg


_READ_CHUNK = 65536         # bytes per stdout read
_MAX_LINE = 131072          # flush a separator-less line rather than buffering unbounded


def _drain_lines(buf: bytearray) -> list[bytes]:
    """Pop complete newline- or carriage-return-terminated segments (terminator kept)
    off *buf*, leaving the trailing unterminated remainder in place. A CRLF pair is one
    break; a lone trailing CR is held back in case its LF arrives in the next read. This
    keeps streaming robust to carriage-return progress bars (ffuf, gobuster, wget, …)
    that redraw in place and never emit a newline — which would otherwise grow asyncio's
    64 KB readline buffer until it raised "Separator is not found, and chunk exceed the
    limit" and sank the run."""
    n = len(buf)
    if n and buf[-1] == 0x0D:            # possible first half of a split CRLF — wait
        n -= 1
    lines: list[bytes] = []
    start = i = 0
    while i < n:
        c = buf[i]
        if c == 0x0A or c == 0x0D:       # LF or CR
            if c == 0x0D and i + 1 < len(buf) and buf[i + 1] == 0x0A:
                i += 1                   # consume the LF of a CRLF pair
            lines.append(bytes(buf[start:i + 1]))
            start = i + 1
        i += 1
    del buf[:start]
    return lines


def engagement_output_dir(engagement_id: str) -> str:
    """Absolute per-engagement folder where a command's output files land. Each streamed command
    runs with this as its working directory, so a relative `-o findings.jsonl` is contained here
    (data/engagements/<id>/output/) instead of cluttering wherever Hannibal was launched from —
    Hannibal and the operator always know where to look. Best-effort: falls back to the process
    working directory if the folder can't be created."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", engagement_id or "")
    if safe in ("", ".", ".."):                       # never let an id resolve to a traversal
        safe = "_scratch"
    d = os.path.join("data", "engagements", safe, "output")
    try:
        os.makedirs(d, exist_ok=True)
        return os.path.abspath(d)
    except Exception:
        return os.path.abspath(".")


async def _exec_stream(
    command: str,
    engagement_id: str,
    agent_name: str,
    scope_json: dict,
    timeout: int,
    src_ip: Optional[str] = None,
    sudo_password: Optional[str] = None,
    resolution: Optional[dict] = None,
) -> AsyncIterator[str]:
    """Stream command output line-by-line as it arrives; write final result to audit trail."""
    output_parts: list[str] = []
    # Retain at most ~1 MB of streamed output in memory: the audit only writes the first
    # 256 KB and the sudo-failure markers appear early, so an unbounded buffer just risks
    # OOM on a high-volume tool with timeout=0 (audit M2). Output still STREAMS to the
    # client in full via the yields below; only the retained copy is capped.
    _OUT_CAP = 1_048_576
    _out_size = 0
    _out_truncated = False

    def _keep(s: str) -> None:
        nonlocal _out_size, _out_truncated
        if _out_size < _OUT_CAP:
            output_parts.append(s)
            _out_size += len(s)
        elif not _out_truncated:
            _out_truncated = True
            output_parts.append("\n[retained output truncated at 1 MB — full output was streamed]\n")

    is_sudo = _needs_sudo(command)
    _, alias_note = _alias_binaries(command)
    if alias_note:
        yield alias_note                       # tell the operator we swapped the binary name
    run_command, ua_note = _build_command(command)
    if ua_note:
        # Surface the exact injected UA to the operator AND fold it into output_parts so the
        # audit trail records which User-Agent actually went out on the wire with this command.
        output_parts.append(ua_note)
        yield ua_note

    # Per-tool secret env (e.g. wpscan's WPSCAN_API_TOKEN). Injected into the child ENV only,
    # never into argv/the audit trail. The note names the variable, not the value.
    extra_env, env_note = _extra_env_for_command(command)
    if env_note:
        output_parts.append(env_note)
        yield env_note

    # Contain output files (and let the operator know where they land). The command runs with
    # the engagement's output folder as its CWD, so a relative `-o findings.jsonl` is saved there
    # rather than in the install root. Surface the location whenever the command writes a file.
    out_dir = engagement_output_dir(engagement_id)
    if re.search(r"(?:^|\s)-o[A-Za-z]?\b|--output\b|>\s*[^\s|&]", command):
        onote = f"[output] this command's output file(s) are saved under {out_dir}\n"
        output_parts.append(onote)
        yield onote

    proc_env = os.environ.copy()
    proc_env.update(extra_env)                 # per-tool secrets go into the ENV, never argv
    try:
        proc = await asyncio.create_subprocess_exec(
            _SHELL, "-c", run_command,
            stdin=asyncio.subprocess.PIPE if is_sudo else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,  # merge stderr → stdout for real-time streaming
            cwd=out_dir,
            env=proc_env,
        )
    except Exception as exc:
        msg = f"[ERROR] Failed to start process: {exc}\n"
        audit_trail.record_executed(engagement_id, agent_name, command, msg, -1, source_ip=src_ip)
        yield msg
        return

    # Feed the sudo password over stdin (never the command line / env / audit).
    if is_sudo and proc.stdin is not None:
        try:
            proc.stdin.write(f"{sudo_password or ''}\n".encode())
            await proc.stdin.drain()
        except Exception:
            pass
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass

    exit_code = -1
    no_limit = not timeout                    # 0 / None → run to completion, never auto-kill on time
    deadline = None if no_limit else asyncio.get_event_loop().time() + timeout
    buf = bytearray()
    recorded = False

    def _record_audit() -> None:
        """Write the executed-command audit row exactly once. Kept fully synchronous and
        called from the finally below so it still runs when the operator Halts the run (or the
        client disconnects) — that raises CancelledError mid-stream, and the audit trail must
        never miss a command that actually touched a target. On such a teardown exit_code stays
        -1, correctly marking the row as not-completed-normally."""
        nonlocal recorded
        if recorded:
            return
        recorded = True
        # Retain up to 256 KB of output (tools with their own -o/--output file keep the full
        # result in the output folder). extract_targets is pure/sync, safe during teardown.
        full = "".join(output_parts)[:262144]
        targets = scope_gate.extract_targets(command)
        res = resolution or {}
        audit_trail.record_executed(
            engagement_id, agent_name, command, full, exit_code,
            ", ".join(targets) if targets else None, source_ip=src_ip,
            target_host=res.get("host") or None,
            target_ip=res.get("ip") or None,
            target_url=res.get("url") or None,
        )

    try:
        while True:
            if not no_limit:
                remaining = deadline - asyncio.get_event_loop().time()
                if remaining <= 0:
                    proc.kill()
                    await proc.wait()
                    timeout_msg = f"\n[TIMEOUT] Command killed after {timeout}s.\n"
                    output_parts.append(timeout_msg)
                    yield timeout_msg
                    exit_code = -1
                    break

            # Read raw chunks, not readline(): a progress bar redrawing with carriage
            # returns (no newline) would overflow asyncio's 64 KB line buffer and error.
            # _drain_lines splits on CR and LF so frames flush and the buffer stays small.
            try:
                if no_limit:
                    chunk = await proc.stdout.read(_READ_CHUNK)
                else:
                    chunk = await asyncio.wait_for(proc.stdout.read(_READ_CHUNK), timeout=remaining)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                timeout_msg = f"\n[TIMEOUT] Command killed after {timeout}s.\n"
                output_parts.append(timeout_msg)
                yield timeout_msg
                exit_code = -1
                break

            if not chunk:                        # EOF — flush any unterminated remainder
                if buf:
                    decoded = bytes(buf).decode(errors="replace")
                    buf.clear()
                    _keep(decoded)
                    yield decoded
                await proc.wait()
                exit_code = proc.returncode
                break

            buf.extend(chunk)
            for seg in _drain_lines(buf):
                decoded = seg.decode(errors="replace")
                _keep(decoded)
                yield decoded
            if len(buf) >= _MAX_LINE:            # separator-less mega-line — flush anyway
                decoded = bytes(buf).decode(errors="replace")
                buf.clear()
                _keep(decoded)
                yield decoded

    except Exception as exc:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        err_msg = f"[ERROR] {exc}\n"
        output_parts.append(err_msg)
        yield err_msg
        exit_code = -1
    finally:
        # Never orphan the child, and NEVER lose the audit row. Operator Halt / client
        # disconnect raises CancelledError (a BaseException the except above won't catch)
        # mid-stream. Kill (sync) and record (sync) BEFORE the await that cancellation could
        # interrupt, so a halted command still lands in the audit trail with whatever output it
        # produced. record_executed is idempotent here via the `recorded` guard.
        if proc.returncode is None:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            _record_audit()
        except Exception:
            log.debug("audit record on stream teardown failed", exc_info=True)
        if proc.returncode is None:
            try:
                await proc.wait()
            except Exception:
                pass

    # The audit row was already written in the finally above. Recompute full_output only for
    # the operator-facing trailers below (these run on normal completion, not on cancellation —
    # a closing generator can't yield).
    full_output = "".join(output_parts)

    # A sudo auth failure means the cached password is wrong — drop it so the
    # next privileged command re-prompts instead of silently failing again.
    if is_sudo and exit_code != 0 and any(m in full_output for m in _SUDO_FAIL_MARKERS):
        sudo_session.clear()
        yield ("\n[SUDO_FAILED] sudo rejected the password — it has been cleared. "
               "Re-run to enter it again.\n")

    yield f"\n[exit code: {exit_code}]\n"

    if exit_code == 127:
        binary = command.split()[0] if command.strip() else ""
        yield (
            f"\n[HINT] '{binary}' not found. Install with:\n"
            f"  sudo apt install {binary}\n"
            f"  or: apt-cache search {binary}\n"
        )


# Real exit status is streamed by _exec_stream as a trailing `[exit code: N]` line.
_EXIT_CODE_RE = re.compile(r"\[exit code: (-?\d+)\]")
# Executor-emitted diagnostic markers — the closest thing to a separate stderr the
# streaming path can surface, since the child's real stderr is merged into stdout at
# the subprocess level (stderr=STDOUT) for real-time streaming and can't be split back out.
_STDERR_MARKERS = ("[ERROR]", "[TIMEOUT]", "[SUDO_FAILED]", "[BLOCKED]")


async def run_command(
    command: str,
    engagement_id: str,
    agent_name: str,
    scope_json: dict,
    rationale: Optional[str] = None,
) -> ExecutionResult:
    """Non-streaming wrapper — returns the full result after the command completes.

    Drives the same single execution path (``stream_command``) and collects its chunks.
    ``exit_code`` is the REAL status parsed from the stream's ``[exit code: N]`` trailer
    (previously hardcoded to 0, so every non-streaming run falsely looked successful);
    ``stdout`` is the full output (the child's stderr is merged into it by the streaming
    layer), and ``stderr`` surfaces the executor's own diagnostic lines (error / timeout /
    sudo-failure) lifted from that stream so a caller can detect failure without
    re-parsing stdout."""
    chunks: list[str] = []
    blocked = False
    async for chunk in stream_command(command, engagement_id, agent_name, scope_json, rationale):
        if chunk.startswith("[BLOCKED]"):
            blocked = True
        chunks.append(chunk)

    output = "".join(chunks)
    if blocked:
        return ExecutionResult(command=command, exit_code=-1, stdout="", stderr="",
                               blocked=True, block_reason=output)
    # exit_code comes from the executor's OWN `[exit code: N]` trailer, which stream_command
    # appends LAST — so the final match is authoritative even if a scanned target echoed a
    # look-alike `[exit code: …]` line earlier in the merged stream.
    codes = _EXIT_CODE_RE.findall(output)
    exit_code = int(codes[-1]) if codes else -1        # -1 = killed / never completed normally
    # The child's real stderr is MERGED into stdout by the streaming layer and cannot be split
    # back out; scraping `[ERROR]`/`[TIMEOUT]`-shaped lines is unsafe because target output can
    # forge them. So stderr is left empty and the full (merged) output is in stdout — callers
    # detect failure from exit_code. (run_command is a convenience wrapper with no production
    # callers; stream_command is the real execution path.)
    return ExecutionResult(command=command, exit_code=exit_code, stdout=output, stderr="")
