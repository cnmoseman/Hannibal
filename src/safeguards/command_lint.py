"""Static linter for generated shell commands against the local tool docs.

Non-destructive belt-and-suspenders: after the LLM generates a command, check
each flag against the flags DOCUMENTED in that tool's skill doc and catch a few
obvious wrong-value patterns. Returns advisory issues — it never rewrites the
command. Used to surface hallucinated flags / bad syntax the prompt rules miss.
"""
from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent.parent
SKILLS_DIR = _ROOT / "skills"
TOOLS_DIR = _ROOT / "tools"

# Upstream tool names the model emits that map to a DIFFERENT Kali binary, so the executor
# aliases them at run time. We resolve to the real doc for flag-checking AND warn the
# operator about the rename. Bare `httpx` on Kali is the Python HTTP library; the recon
# prober ships as `httpx-toolkit`.
_BINARY_ALIASES = {"httpx": "httpx-toolkit"}

# Flag-looking token: -x, -sV, --script, --max-time …
_FLAG = re.compile(r"(?<![\w-])(--?[A-Za-z][A-Za-z0-9-]*)")
_LEADING = ("sudo", "doas", "proxychains", "proxychains4", "time")

# Unresolved placeholders the model must never emit (prompts.py forbids these,
# but small models still slip them in). <angle>, {brace}, or known stand-ins.
# A `{brace}` preceded by `%` (curl format specifier, e.g. `-w "%{http_code}"`) or `$`
# (shell var, `${VAR}`) is real syntax, not a placeholder — the negative lookbehind skips it.
_PLACEHOLDER = re.compile(
    r"<[A-Za-z0-9_. -]+>|(?<![%$])\{[A-Za-z0-9_. -]+\}|"
    r"\b(?:TARGET_IP|TARGET_HOST|TARGET|DOMAIN|IP_RANGE|ATTACKER_IP|YOUR_IP|LHOST_IP)\b"
)


@lru_cache(maxsize=1)
def _tool_names() -> frozenset[str]:
    return frozenset(p.stem for p in TOOLS_DIR.glob("*.yaml"))


@lru_cache(maxsize=256)
def allowed_flags(tool: str) -> frozenset[str]:
    """Every flag-looking token anywhere in the tool's doc = its documented set."""
    md = SKILLS_DIR / f"{tool}.md"
    if not md.exists():
        return frozenset()
    return frozenset(_FLAG.findall(md.read_text(encoding="utf-8", errors="replace")))


def _short_with_value(flag: str, allowed: frozenset[str]) -> bool:
    """True if `flag` is a documented short option with an attached numeric value.

    nmap-style compact forms like `-p445` or `-T4` are valid even though the
    exact token isn't in the doc — the bare short flag (`-p`, `-T`) is.
    """
    m = re.match(r"^(-[A-Za-z])[0-9].*$", flag)
    return bool(m and m.group(1) in allowed)


def _first_tool(segment: str) -> str:
    toks = segment.split()
    i = 0
    while i < len(toks) and toks[i] in _LEADING:
        i += 1
    return Path(toks[i]).name if i < len(toks) else ""


# Content-discovery tools whose wordlist argument we validate. Most take `-w/--wordlist`;
# dirb takes the wordlist as a positional arg (`dirb <url> <wordlist>`).
_WORDLIST_FLAGS = ("-w", "--wordlist")


def _lint_wordlist_paths(seg: str, tool: str) -> list[str]:
    """Flag a wordlist path that does NOT exist on disk — a missing -w path makes the whole
    ffuf/feroxbuster/dirb/gobuster run fail at launch. Points at a real installed list so the
    advisory is actionable. Only concrete absolute paths are checked (FUZZ/keyword/var forms
    are left alone)."""
    toks = seg.split()
    candidates: list[str] = []
    for j, tok in enumerate(toks):
        head, _, inline = tok.partition("=")
        if head in _WORDLIST_FLAGS:
            val = inline if inline else (toks[j + 1] if j + 1 < len(toks) else "")
            if val:
                candidates.append(val)
    # dirb's wordlist is the 2nd POSITIONAL arg: `dirb <url> <wordlist> [options]`. Only that
    # slot is a wordlist — scanning for any .txt would wrongly flag `-o <output>.txt` etc.
    if tool == "dirb" and len(toks) >= 3 and not toks[2].startswith("-"):
        candidates.append(toks[2])
    issues: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        path = raw.split(":", 1)[0]       # ffuf allows /path/list.txt:KEYWORD
        if not path.startswith("/") or "FUZZ" in path or "$" in path or path in seen:
            continue                      # not a concrete absolute path — skip
        seen.add(path)
        if os.path.isfile(path):
            continue
        # Only flag when the parent directory EXISTS but the file doesn't — a genuine
        # "named a file that isn't in that dir" error. If the whole wordlist tree is
        # absent (a different host, or hermetic CI), we can't judge, so stay silent
        # rather than false-flag a path that's simply valid elsewhere.
        if not os.path.isdir(os.path.dirname(path)):
            continue
        suggestion = ""
        try:
            from src.osint.wordlists import select_wordlist
            real = select_wordlist(None)
            if real:
                suggestion = f" — use an installed list, e.g. {real}"
        except Exception:
            pass
        issues.append(f"wordlist `{path}` does not exist on this host{suggestion}")
    return issues


def lint_command(cmd: str) -> list[str]:
    """Return advisory issues for a single command line. Empty = clean / unknown."""
    from src.safeguards.scope_gate import check_command_chaining
    issues: list[str] = []
    # Surface command chaining/substitution/pipe-into-shell up front. NOTE: containment only
    # HARD-BLOCKS unattended (autopilot) runs — an operator running this interactively is not
    # blocked — so lint is advisory here. The pipe-into-interpreter case is reworded to a
    # caution (not "not allowed") to avoid claiming a block that doesn't happen for attended.
    chain = check_command_chaining(cmd or "")
    if chain:
        if "piping into an interpreter" in chain:
            issues.append("piping target output into a shell/interpreter runs it as code — "
                          "avoid unless you fully trust the upstream source")
        else:
            issues.append(chain)
    seg = re.split(r"[|;&]", (cmd or "").strip(), maxsplit=1)[0].strip()  # first pipeline segment
    if not seg:
        return issues
    # Placeholder check applies to any command, even tools we don't track.
    for m in dict.fromkeys(p.group(0) for p in _PLACEHOLDER.finditer(seg)):
        issues.append(f"unresolved placeholder `{m}` — replace with a real value from scope")
    tool = _first_tool(seg)
    if tool in _BINARY_ALIASES:
        aliased = _BINARY_ALIASES[tool]
        issues.append(
            f"`{tool}` on Kali is the Python HTTP library (no `-u`/`-json`); the recon prober "
            f"is `{aliased}` — use `{aliased}` (the executor auto-corrects this)."
        )
        tool = aliased                     # validate this command's flags against the real doc
    # Wordlist-path existence — checked for ANY tool (not just tracked ones) so a
    # hallucinated -w path is caught even on tools without a local flag doc.
    issues += _lint_wordlist_paths(seg, tool)
    if tool not in _tool_names():
        return issues  # not one of our tools — only placeholder + wordlist checks apply
    allowed = allowed_flags(tool)
    if not allowed:
        return issues
    toks = seg.split()
    for j, tok in enumerate(toks):
        if not re.match(r"^--?[A-Za-z]", tok):
            continue
        flag = tok.split("=", 1)[0]
        if flag not in allowed and not _short_with_value(flag, allowed):
            issues.append(
                f"{tool}: flag `{flag}` is not in the local reference — verify with `{tool} --help`"
            )
        # Targeted wrong-value check: nmap -p takes ports/ranges, not words.
        if tool == "nmap" and flag == "-p" and j + 1 < len(toks):
            val = toks[j + 1]
            if not re.match(r"^[0-9TUS:,\-\*]+$", val):
                issues.append(
                    f"nmap: `-p {val}` is invalid — -p takes ports/ranges (e.g. 80,443 or 1-1000)"
                )
    # nuclei: `-t/-templates` sets the template POOL; `-tags`/`-severity` only FILTER within it.
    # Passing both narrows the scan (tag-matched templates outside the -t path are skipped), so a
    # tag scan should use -tags ALONE. Very common LLM over-specification (e.g. `-tags x -t http/cve`).
    if tool == "nuclei":
        present = {t.split("=", 1)[0] for t in toks if re.match(r"^--?[A-Za-z]", t)}
        if "-tags" in present and ("-t" in present or "-templates" in present):
            issues.append(
                "nuclei: don't combine `-t`/`-templates` with `-tags` — `-t` sets the template "
                "pool and `-tags` only filters within it, so tag-matched templates outside that "
                "path are skipped. Drop `-t` and use `-tags <tech>` alone for a full tag scan."
            )
    return issues


def lint_output(text: str) -> list[tuple[str, list[str]]]:
    """Lint every :::cmd block (line 1 = the command) in an LLM answer."""
    out: list[tuple[str, list[str]]] = []
    for block in re.findall(r":::cmd\s*\n(.*?):::", text or "", re.DOTALL):
        lines = block.strip().splitlines()
        line1 = lines[0].strip() if lines else ""
        if line1:
            out.append((line1, lint_command(line1)))
    return out
