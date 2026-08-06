"""Tool-presence diagnostic group.

Walks the loaded tool registry and, for each definition, decides whether the tool's
binary must be on PATH here. Classification (matches the design doc):

  * runnable is False (reference-only, mimikatz-style) OR platform == 'windows'
      -> SKIP: never meant to run on this Linux host, so absence is not a fault.
  * gui is True (burpsuite-style desktop app)
      -> present: OK ; absent: WARN (a headless recon box legitimately lacks it).
  * everything else (a normal CLI tool)
      -> present: OK ; absent: FAIL with a `sudo apt install <binary>` fix hint.

Malformed YAML (registry parse errors) surface as FAIL rows so a broken definition
is visible in the health picture rather than silently missing from the tool list.

IO is injected: `which_fn` (defaults to shutil.which) is the only thing that touches
the filesystem. No tool is ever executed.
"""
from __future__ import annotations

import os
import shlex
import shutil
from typing import Callable

from src.doctor.model import CheckResult, Status
from src.tools import registry as tool_registry

WhichFn = Callable[[str], str | None]
ExistsFn = Callable[[str], bool]

# Interpreters that front a script path: for `python /opt/x/foo.py …` the tool's real
# install marker is the script (or the interpreter), not a PATH binary named after it.
_INTERPRETERS = {"python", "python3", "python2", "node", "nodejs", "ruby", "perl", "php",
                 "bash", "sh", "pwsh"}


def _exec_paths_from_invocations(tool) -> list[str]:
    """Absolute executable/script paths a tool invokes (e.g. `/opt/ADWSHound/adwshound.py`).

    Many Hannibal tools install to /opt and run by ABSOLUTE path from the app CWD, so no
    binary named after them is ever on PATH — `which` would false-flag them missing even
    when correctly installed. We treat the command word (and, when it's an interpreter,
    the following script arg) as the install marker; plain arg paths (wordlists, configs)
    are ignored so an existing `/usr/share/...` file can't false-positive an absent tool.
    """
    paths: list[str] = []
    for inv in getattr(tool, "invocations", []) or []:
        tmpl = getattr(inv, "template", "") or ""
        try:
            toks = shlex.split(tmpl)
        except ValueError:
            toks = tmpl.split()
        if not toks:
            continue
        first = toks[0]
        base = os.path.basename(first).lower()
        if first.startswith("/"):
            paths.append(first)                       # e.g. /opt/x/.venv/bin/python
        if base in _INTERPRETERS and len(toks) > 1 and toks[1].startswith("/"):
            paths.append(toks[1])                     # the script it runs: /opt/x/foo.py
    return paths


def run_tools_checks(which_fn: WhichFn = shutil.which,
                     exists_fn: ExistsFn = os.path.exists) -> list[CheckResult]:
    """Presence + classification for every registered tool, plus registry error rows."""
    results: list[CheckResult] = []

    gui = tool_registry.gui_binaries()

    for tool in sorted(tool_registry.list_tools(), key=lambda t: (t.name or "").lower()):
        name = tool.name or "?"
        binary = (tool.binary or "").strip()
        platform = (getattr(tool, "platform", "") or "linux").lower()
        is_runnable = getattr(tool, "runnable", True)
        install = getattr(tool, "install", None)
        blc = binary.lower()
        meta = {"binary": binary, "platform": platform}
        # Prefer an explicit install hint; the generic apt line is wrong for non-apt tools.
        apt_fix = install or f"sudo apt install {binary}  (or re-run setup.sh)"
        gui_fix = install or f"sudo apt install {binary}"

        # Reference-only or Windows-targeted tools never run on this host: SKIP, not FAIL.
        if not is_runnable or platform == "windows":
            reason = "reference-only" if not is_runnable else "windows-only"
            results.append(CheckResult(
                id=f"tools.{name}", group="tools", label=name, status=Status.skip,
                detail=f"{reason}; not expected on this host", meta=meta))
            continue

        if not binary:
            results.append(CheckResult(
                id=f"tools.{name}", group="tools", label=name, status=Status.fail,
                detail="tool definition has no binary", meta=meta))
            continue

        # A tool installed to /opt (absolute-path invocations) is present when its script/
        # exec exists on disk — checked BEFORE `which`, which would never resolve it.
        exec_paths = _exec_paths_from_invocations(tool)
        if exec_paths:
            resolved = next((p for p in exec_paths if exists_fn(p)), "")
            present = bool(resolved)
            detail_ok = f"{os.path.basename(resolved) or binary} -> {resolved}"
            detail_miss = f"install path not found ({', '.join(exec_paths[:2])})"
        else:
            resolved = which_fn(binary) or ""
            present = bool(resolved)
            detail_ok = f"{binary} -> {resolved}"
            detail_miss = f"binary '{binary}' not found on PATH"

        meta["resolved"] = resolved

        if present:
            results.append(CheckResult(
                id=f"tools.{name}", group="tools", label=name, status=Status.ok,
                detail=detail_ok, meta=meta))
        elif blc in gui or getattr(tool, "gui", False):
            # A GUI desktop app: its absence degrades a manual workflow, not the headless
            # runtime — WARN so a clean server still scores clean.
            results.append(CheckResult(
                id=f"tools.{name}", group="tools", label=name, status=Status.warn,
                detail=f"GUI tool '{binary}' not installed (optional on a headless host)",
                fix=gui_fix, meta=meta))
        else:
            results.append(CheckResult(
                id=f"tools.{name}", group="tools", label=name, status=Status.fail,
                detail=detail_miss, fix=apt_fix, meta=meta))

    # Malformed YAML definitions the registry couldn't load — surface as FAIL rows.
    for fname, err in sorted(tool_registry.get_errors().items()):
        results.append(CheckResult(
            id=f"tools.registry_error.{fname}", group="tools",
            label=f"registry: {fname}", status=Status.fail,
            detail=f"malformed tool definition: {str(err)[:200]}",
            fix="fix or remove the YAML file, then reload", meta={"file": fname}))

    return results
