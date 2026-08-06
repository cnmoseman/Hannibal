"""Post-generation command corrections for LLM-emitted :::cmd blocks.

Belt-and-suspenders companion to `command_lint`: the linter advises, this
module rewrites. Corrections are applied ONLY to the first non-empty line of
each `:::cmd ... :::` fenced block (the run line); prose, description text,
and any subsequent lines in the body are preserved verbatim. Content outside
`:::cmd` fences is never touched.

Every correction here was derived from a tool-flag audit against upstream
docs — each fixes a flag the local skill files documented incorrectly, so a
skill-file edit alone wouldn't fix chat output (only skill *summaries* are
injected into the prompt; see `src.agents.graph._format_relevant_skills`).

Pure module: no I/O, no import-time side effects. On any internal error the
public API returns its input unchanged and logs a WARNING.
"""
from __future__ import annotations

import logging
import re

log = logging.getLogger(__name__)

_LEADING = ("sudo", "doas", "proxychains", "proxychains4", "time")


def _first_binary(cmd: str) -> str:
    """Return the basename of the first real binary in `cmd`, skipping sudo/env/path.

    Handles: leading `sudo`, `env VAR=x`, `KEY=VAL`, `./binary`, `/abs/path/binary`.
    Returns "" when the command has no identifiable binary token.
    """
    toks = (cmd or "").strip().split()
    i = 0
    while i < len(toks):
        tok = toks[i]
        if tok in _LEADING:
            i += 1
            continue
        if tok == "env":
            i += 1
            # skip VAR=val assignments after `env`
            while i < len(toks) and "=" in toks[i] and not toks[i].startswith("-"):
                i += 1
            continue
        # bare VAR=val prefix (e.g. `LD_PRELOAD=x tool ...`)
        if "=" in tok and not tok.startswith("-") and "/" not in tok.split("=", 1)[0]:
            head = tok.split("=", 1)[0]
            if head.replace("_", "").isalnum():
                i += 1
                continue
        break
    if i >= len(toks):
        return ""
    binary = toks[i]
    # strip ./ and any leading directory path
    if binary.startswith("./"):
        binary = binary[2:]
    if "/" in binary:
        binary = binary.rsplit("/", 1)[1]
    return binary


# ---------------------------------------------------------------------------
# Correction table: {tool_name -> [(compiled_pattern, replacement_or_callable, note)]}
#
# `tool_name` is matched against `_first_binary(cmd)` (lower-cased for
# case-insensitive tool names like theHarvester/theharvester). PowerShell
# cmdlet corrections use the sentinel tool key "*ps*" — they run on every
# command regardless of leading binary (pwsh -Command "...", raw cmdlet, etc.)
# because a PS pipeline may not even have a "binary" in the shell sense.
# ---------------------------------------------------------------------------

_GOBUSTER_DNS_D = re.compile(r"\s-d\s+(\S+)")
_LYNIS_REMOTE_SSH = re.compile(
    r"\baudit\s+system\s+--remote\s+(\S+)(?:\s+--ssh-user\s+\S+)?"
)
_LYNIS_SSH_REMOTE = re.compile(
    r"\baudit\s+system\s+--ssh-user\s+\S+\s+--remote\s+(\S+)"
)
# Match `-b google` ONLY when it's the sole source — refuse to touch a comma-list
# like `-b google,bing` or `-b bing,google` (that would silently mangle the
# operator's declared source list, and both forms already contain other valid
# sources so leave them alone).
_THEHARVESTER_B_GOOGLE = re.compile(r"(-b\s+)google(?![,\w-])", re.IGNORECASE)
_RECONNG_M = re.compile(r"\brecon-ng\s+-m\s+\S+(\s+-o\s+SOURCE=\S+)?")
_AZUREHOUND_UP = re.compile(r"-u\s+(\S+)\s+-p\s+(\S+)")
# Tenant may appear as `--tenant` (long form) or `-t` (short form). Presence of
# either is the "SP-auth" signature that distinguishes from plain `-u <username>`
# device-code auth (which never has a tenant flag on the same command).
_AZUREHOUND_TENANT = re.compile(r"(?:\s|^)(?:--tenant|-t)(?:\s|=)")
_AZUREHOUND_ACCESS_TOKEN = re.compile(r"--access-token\s+(\S+)")
_AZUREHOUND_LIST_CSV = re.compile(r"\blist\s+([\w-]+(?:,[\w-]+)+)\b")
_CLOUDSPLOIT_SCAN = re.compile(r"\bcloudsploit\s+scan\s+--(azure|aws|gcp|oracle)\b")
_CLOUDSPLOIT_NODE = re.compile(r"\bnode\s+index\.js\s+--(azure|aws|gcp|oracle)\b")
_PROWLER_M_JSON = re.compile(r"(-M\s+)json\b(?!-)")
_MICROBURST_BLOBS = re.compile(r"\bGet-MicroBurstAzureBlobs\b")
_EMPIRE_REST = re.compile(
    r"\bempire\s+--rest(\s+--username\s+\S+)?(\s+--password\s+\S+)?"
)
_EMPIRE_CLIENT = re.compile(r"\bempire\s+--client\b")
_KISMET_NCURSES = re.compile(r"\bkismet\s+--no-ncurses\b")
_KOMISER_CONFIGURE = re.compile(r"\bkomiser\s+configure\b")
_ROADRECON_ALLGROUPS = re.compile(r"\broadrecon\s+gather\s+--all-groups\b")
_SCOUT_AZURE_SUB_ID = re.compile(
    r"(scout\s+azure[^\n]*?)--subscription-id\s+(\S+)"
)
_NOSQLMAP_ATTACK = re.compile(r"\bnosqlmap\s+--attack\s+(\S+)")

# PowerShell cmdlet renames (case-insensitive). Each: (compiled_pattern, replacement, note).
_POWERZURE_MAP = [
    ("Get-PowerZureFunctions", "Get-AzureTarget"),
    ("Get-AzureADUsers", "Get-AzureADUser"),
    ("Get-AzureServicePrincipals", "Get-AzureADServicePrincipal"),
    ("Get-AzureAppSecrets", "Get-AzureKeyVaultContent"),
    ("Get-AzureKeyVaults", "Get-AzureKeyVault"),
    ("Get-AzureKeyVaultSecrets", "Get-AzureKeyVaultContent"),
    ("Get-AzureStorageAccounts", "Get-AzureStorageContent"),
    ("New-AzureBackdoorUser", "New-AzureBackdoor"),
    ("Invoke-AzureRunbookPrivEsc", "Get-AzureRunbookContent"),
]
_POWERZURE_COMPILED = [
    (re.compile(rf"\b{re.escape(old)}\b", re.IGNORECASE), new, f"powerzure: {old} -> {new}")
    for old, new in _POWERZURE_MAP
]

_MICROBURST_NOTE = "microburst: Get-MicroBurstAzureBlobs (fabricated) -> Get-AzStorageKeysREST"

# A browser User-Agent contains spaces. If the model emits it UNQUOTED (after -A/-U/
# --user-agent, or bare), the shell splits it and a tool that takes positional targets
# (whatweb, nuclei, httpx) treats each UA fragment — e.g. `Chrome/151.0.0.0` — as a
# target. Match a `Mozilla/5.0 (...)` UA and its trailing `Token/version` / `(...)` /
# Mobile / Safari parts, stopping before a URL or flag. Greedy over the UA, so the whole
# thing is captured as one span to wrap.
_UA_UNQUOTED = re.compile(
    r"(Mozilla/5\.0 \([^)]*\)(?:\s+(?:\([^)]*\)|[A-Za-z][\w.+-]*/[\w.]+|Mobile|Safari))*)"
)


def _fix_gobuster(cmd: str) -> tuple[str, list[str]]:
    # Dispatcher already confirmed the first-binary is gobuster (works under
    # `sudo`, `env`, `./gobuster`, `/usr/bin/gobuster`). Now find the subcommand
    # — the first non-flag token AFTER the binary — and only rewrite for `dns`.
    # `gobuster dir`/`vhost` never accept `-d`/`--domain`, so leaving them alone
    # is correct: if the model emitted `-d` there it's a different bug (unknown
    # flag) that our linter (not this rewriter) should surface.
    toks = cmd.split()
    # Locate the first token that ends with "gobuster" (basename match, handles
    # /usr/bin/gobuster and ./gobuster) then look at the token after it.
    for i, tok in enumerate(toks):
        base = tok.rsplit("/", 1)[-1].lstrip("./")
        if base == "gobuster" and i + 1 < len(toks) and toks[i + 1] == "dns":
            new, n = _GOBUSTER_DNS_D.subn(r" --domain \1", cmd)
            if n:
                return new, ["gobuster dns: -d -> --domain"]
            break
    return cmd, []


def _fix_lynis(cmd: str) -> tuple[str, list[str]]:
    notes: list[str] = []
    new = _LYNIS_REMOTE_SSH.sub(r"audit system remote \1", cmd)
    if new != cmd:
        notes.append("lynis: --remote/--ssh-user -> positional remote <host>")
        cmd = new
    new = _LYNIS_SSH_REMOTE.sub(r"audit system remote \1", cmd)
    if new != cmd:
        if not notes:
            notes.append("lynis: --remote/--ssh-user -> positional remote <host>")
        cmd = new
    return cmd, notes


def _fix_theharvester(cmd: str) -> tuple[str, list[str]]:
    new, n = _THEHARVESTER_B_GOOGLE.subn(r"\1duckduckgo", cmd)
    if n:
        return new, ["theHarvester: -b google (invalid source) -> -b duckduckgo"]
    return cmd, []


def _fix_reconng(cmd: str) -> tuple[str, list[str]]:
    if _RECONNG_M.search(cmd):
        stub = "recon-ng -r resource.rc  # NOTE: -m/-o flags do not exist; put commands in resource.rc"
        return stub, ["recon-ng: -m/-o SOURCE= flags do not exist -> use -r resource.rc"]
    return cmd, []


def _fix_azurehound(cmd: str) -> tuple[str, list[str]]:
    notes: list[str] = []
    # SP auth: only when --tenant present (distinguishes from plain -u device-code form).
    if _AZUREHOUND_TENANT.search(cmd):
        new, n = _AZUREHOUND_UP.subn(r"-a \1 -s \2", cmd)
        if n:
            notes.append("azurehound: SP auth -u/-p -> -a/-s")
            cmd = new
    new, n = _AZUREHOUND_ACCESS_TOKEN.subn(r"--jwt \1", cmd)
    if n:
        notes.append("azurehound: --access-token -> --jwt")
        cmd = new
    m = _AZUREHOUND_LIST_CSV.search(cmd)
    if m:
        first = m.group(1).split(",")[0]
        replacement = f"list {first}  # NOTE: repeat for each type; comma-list is not supported"
        cmd = cmd[: m.start()] + replacement + cmd[m.end() :]
        notes.append("azurehound: comma-list list <a,b,c> -> per-type invocations")
    return cmd, notes


def _fix_cloudsploit(cmd: str) -> tuple[str, list[str]]:
    notes: list[str] = []
    new, n = _CLOUDSPLOIT_SCAN.subn(r"./index.js --cloud \1", cmd)
    if n:
        notes.append("cloudsploit: 'scan --<provider>' -> './index.js --cloud <provider>'")
        cmd = new
    new, n = _CLOUDSPLOIT_NODE.subn(r"node index.js --cloud \1", cmd)
    if n:
        notes.append("cloudsploit: 'node index.js --<provider>' -> 'node index.js --cloud <provider>'")
        cmd = new
    return cmd, notes


def _fix_prowler(cmd: str) -> tuple[str, list[str]]:
    new, n = _PROWLER_M_JSON.subn(r"\1json-ocsf", cmd)
    if n:
        return new, ["prowler: -M json (dropped in v4) -> -M json-ocsf"]
    return cmd, []


def _fix_empire(cmd: str) -> tuple[str, list[str]]:
    notes: list[str] = []
    new, n = _EMPIRE_REST.subn("empire server", cmd)
    if n:
        notes.append("empire: --rest/--username/--password (2.x) -> 'empire server' (5.x)")
        cmd = new
    new, n = _EMPIRE_CLIENT.subn("empire client", cmd)
    if n:
        notes.append("empire: --client (2.x) -> 'empire client' (5.x)")
        cmd = new
    return cmd, notes


def _fix_kismet(cmd: str) -> tuple[str, list[str]]:
    new, n = _KISMET_NCURSES.subn("kismet --no-daemonize", cmd)
    if n:
        return new, ["kismet: --no-ncurses (removed) -> --no-daemonize"]
    return cmd, []


def _fix_komiser(cmd: str) -> tuple[str, list[str]]:
    new, n = _KOMISER_CONFIGURE.subn(
        "komiser version  # NOTE: komiser has no 'configure' subcommand; hand-author config.toml",
        cmd,
    )
    if n:
        return new, ["komiser: 'configure' subcommand does not exist"]
    return cmd, []


def _fix_roadrecon(cmd: str) -> tuple[str, list[str]]:
    new, n = _ROADRECON_ALLGROUPS.subn("roadrecon gather", cmd)
    if n:
        return new, ["roadrecon: --all-groups is not a flag (default behavior)"]
    return cmd, []


def _fix_scoutsuite(cmd: str) -> tuple[str, list[str]]:
    new, n = _SCOUT_AZURE_SUB_ID.subn(r"\1--subscriptions \2", cmd)
    if n:
        return new, ["scoutsuite: --subscription-id -> --subscriptions"]
    return cmd, []


def _fix_nosqlmap(cmd: str) -> tuple[str, list[str]]:
    new, n = _NOSQLMAP_ATTACK.subn(r"nosqlmap -t \1", cmd)
    if n:
        return new, ["nosqlmap: --attack <target> (misuse) -> -t <target>"]
    return cmd, []


def _fix_microburst(cmd: str) -> tuple[str, list[str]]:
    new, n = _MICROBURST_BLOBS.subn("Get-AzStorageKeysREST", cmd)
    if n:
        return new, [_MICROBURST_NOTE]
    return cmd, []


def _fix_user_agent_quoting(cmd: str) -> tuple[str, list[str]]:
    """Wrap an unquoted browser User-Agent in double quotes so its spaces don't split
    into extra shell args / scan targets. Skips a UA that is already inside a quote
    (e.g. a `-H "User-Agent: Mozilla/5.0 ..."` header) by checking quote parity before
    the match — double-quoting that would break the command."""
    def repl(m: "re.Match[str]") -> str:
        prefix = cmd[: m.start()]
        # Already inside an open single/double quote -> leave verbatim.
        if prefix.count('"') % 2 == 1 or prefix.count("'") % 2 == 1:
            return m.group(0)
        return '"' + m.group(1) + '"'

    new = _UA_UNQUOTED.sub(repl, cmd)
    if new != cmd:
        return new, ["user-agent: wrapped unquoted UA in double quotes"]
    return cmd, []


def _fix_powershell_cmdlets(cmd: str) -> tuple[str, list[str]]:
    """Run all PowerShell-cmdlet substitutions. Applied unconditionally per line
    because a PS pipeline's leading token may not be `pwsh` — the cmdlet name
    itself is the discriminator."""
    notes: list[str] = []
    for pattern, replacement, note in _POWERZURE_COMPILED:
        new, n = pattern.subn(replacement, cmd)
        if n:
            notes.append(note)
            cmd = new
    # Get-MicroBurstAzureBlobs — also a bare-cmdlet substitution, no binary check.
    new, n = _MICROBURST_BLOBS.subn("Get-AzStorageKeysREST", cmd)
    if n:
        notes.append(_MICROBURST_NOTE)
        cmd = new
    return cmd, notes


# {tool_key -> handler_fn}. Handlers each return (new_cmd, notes).
_TOOL_HANDLERS = {
    "gobuster": _fix_gobuster,
    "lynis": _fix_lynis,
    "theharvester": _fix_theharvester,
    "recon-ng": _fix_reconng,
    "azurehound": _fix_azurehound,
    "cloudsploit": _fix_cloudsploit,
    "prowler": _fix_prowler,
    "empire": _fix_empire,
    "kismet": _fix_kismet,
    "komiser": _fix_komiser,
    "roadrecon": _fix_roadrecon,
    "scout": _fix_scoutsuite,
    "nosqlmap": _fix_nosqlmap,
    "node": _fix_cloudsploit,   # cloudsploit-when-invoked-as-node
}

_CMD_BLOCK_RE = re.compile(r"(:::cmd\s*\n)(.*?)(\n:::)", re.DOTALL)


def apply_line(cmd_line: str) -> tuple[str, list[str]]:
    """Correct a single command line (the raw first non-empty line of a :::cmd body).

    Returns `(corrected_line, notes_applied)`. `notes_applied` is a list of
    short audit strings like `"gobuster dns: -d -> --domain"`.
    """
    if not cmd_line:
        return cmd_line, []
    notes: list[str] = []
    try:
        binary = _first_binary(cmd_line).lower()
        handler = _TOOL_HANDLERS.get(binary)
        if handler is not None:
            cmd_line, tool_notes = handler(cmd_line)
            notes.extend(tool_notes)
        # PowerShell cmdlet substitutions run on every line regardless of binary.
        cmd_line, ps_notes = _fix_powershell_cmdlets(cmd_line)
        notes.extend(ps_notes)
        # UA quoting runs on every line too — a UA can appear in curl/ffuf/nuclei/whatweb/…
        cmd_line, ua_notes = _fix_user_agent_quoting(cmd_line)
        notes.extend(ua_notes)
    except Exception:
        log.warning("command_corrections.apply_line failed", exc_info=True)
        return cmd_line, []
    return cmd_line, notes


def _rewrite_block(body: str) -> tuple[str, list[str]]:
    """Correct the FIRST non-empty line of a :::cmd body; preserve the rest verbatim."""
    lines = body.split("\n")
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        # Preserve leading whitespace so the block re-assembles byte-identical
        # when there's no correction to apply.
        leading = line[: len(line) - len(line.lstrip())]
        corrected, notes = apply_line(stripped)
        if corrected != stripped:
            lines[idx] = leading + corrected
        return "\n".join(lines), notes
    return body, []


def apply(text: str) -> str:
    """Rewrite `:::cmd ... :::` blocks in `text` per the correction table.

    Only the first non-empty line of each block is touched; content outside
    `:::cmd` fences is preserved verbatim. Never raises — on any internal
    error the input is returned unchanged and a WARNING is logged.
    """
    corrected, _ = apply_with_log(text)
    return corrected


def apply_with_log(text: str) -> tuple[str, list[str]]:
    """Same as `apply`, plus the full list of correction notes across all blocks.

    Used by the WebSocket streaming seam so each correction can be recorded to
    the server log with a stable, greppable prefix.
    """
    if not text:
        return text, []
    try:
        all_notes: list[str] = []

        def _sub(m: "re.Match[str]") -> str:
            open_fence, body, close_fence = m.group(1), m.group(2), m.group(3)
            new_body, notes = _rewrite_block(body)
            all_notes.extend(notes)
            return open_fence + new_body + close_fence

        return _CMD_BLOCK_RE.sub(_sub, text), all_notes
    except Exception:
        log.warning("command_corrections.apply failed", exc_info=True)
        return text, []
