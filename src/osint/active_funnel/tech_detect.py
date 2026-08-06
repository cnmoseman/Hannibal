"""Deep technology fingerprinting via ProjectDiscovery httpx (`-tech-detect`).

The Visual stage already harvests browser-detected technologies from gowitness. httpx's
tech-detect runs the maintained open Wappalyzer engine (wappalyzergo) against the HTTP
response + fingerprint DB, which catches backend/version detail a browser DOM sniff misses
(server frameworks, CMS plugins, "PHP 8.1", "Apache 2.4.52", …). We UNION the two so the
node ends up with the richer combined set.

Best-effort by design: if httpx isn't installed, times out, or a host is down, we return
no extra technologies and the Fingerprint stage carries on — enrichment must never break
the funnel. This shells out to `httpx-toolkit` (the Kali binary name, chosen to avoid
colliding with the Python `httpx` library) and falls back to a `httpx` on PATH only when
it is the ProjectDiscovery Go build, never the Python CLI.
"""
from __future__ import annotations

import asyncio
import json
import shutil
from typing import Iterable, Optional
from src.osint import audit_exec

# gowitness caps memory via threads; a single-URL probe is cheap, but bound wall-time so a
# tarpit host can't stall the whole Fingerprint stage.
_TIMEOUT = 25.0


def _resolve_binary() -> Optional[str]:
    """The ProjectDiscovery httpx binary, or None. Prefer the Kali `httpx-toolkit` name;
    only accept a bare `httpx` when it is NOT the Python library shim on PATH."""
    b = shutil.which("httpx-toolkit")
    if b:
        return b
    b = shutil.which("httpx")
    if not b:
        return None
    # The Python `httpx` CLI is a python shim (`#!/usr/bin/python3`). Sniff the first bytes;
    # a Go binary is not a text script. Best-effort — on any read error, don't use it.
    try:
        with open(b, "rb") as fh:
            head = fh.read(64)
        if head.startswith(b"#!") and b"python" in head:
            return None
    except OSError:
        return None
    return b


def _parse_httpx_tech(text: str) -> list[str]:
    """Pull the `tech` array out of httpx's JSONL output. One JSON object per live host;
    field presence varies with the flags requested, so guard every key."""
    names: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            continue
        tech = obj.get("tech") or obj.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        if isinstance(tech, list):
            names.extend(str(t) for t in tech if t)
    return names


def merge_tech(existing: Optional[Iterable[str]], extra: Optional[Iterable[str]]) -> list[str]:
    """Union two technology lists, case-insensitively de-duped, preserving first-seen order
    (gowitness's browser-detected set leads, httpx's additions follow)."""
    seen: set[str] = set()
    out: list[str] = []
    for name in list(existing or []) + list(extra or []):
        name = str(name).strip()
        if not name:
            continue
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(name)
    return out


async def httpx_technologies(url: str, *, timeout: float = _TIMEOUT) -> list[str]:
    """Run httpx tech-detect on a single URL and return the detected technologies.
    Best-effort: returns [] if httpx is missing, errors, or times out."""
    binary = _resolve_binary()
    if not binary or not url:
        return []
    # Present a real rotating browser UA (shared repository) rather than httpx's default,
    # which identifies the scanner. -H sets it for the probe request.
    from src.osint.http_client import random_user_agent
    cmd = [binary, "-u", url, "-json", "-silent", "-tech-detect", "-status-code",
           "-no-color", "-disable-update-check",
           "-H", f"User-Agent: {random_user_agent()}"]
    proc = None
    try:
        proc = await audit_exec.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        if proc and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        return []
    return _parse_httpx_tech(out_bytes.decode("utf-8", "replace"))
