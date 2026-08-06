"""Agentic verification of confident dork hits via Claude Code (subscription).

Opt-in phase-2 step layered on top of the snippet-only dork judge ([[dork_runner]]).
It takes the *confident* (>=0.9) hits from a dork run and hands them to Claude Code
running WITH its WebFetch tool enabled, so the agent can pull each candidate page,
inspect the real content, and return a curated "high-value — please verify" shortlist.

OPSEC — HYBRID default (user-chosen): off-site leak URLs (pastebin/github/gist/etc.)
are always fetchable; URLs on the TARGET's own registrable domain are judged
snippet-only UNLESS `active=True`. This keeps the operator's host from actively
touching target infra without an explicit per-run opt-in. The snippet-only pipeline
upstream stays unchanged.

Distinct from the LangChain `claude_code` chat provider (which runs `claude -p` with
tools DENIED). Here we deliberately invoke the CLI with `--allowedTools WebFetch` so
the agent can browse; all other tools remain auto-denied in print mode.
"""
from __future__ import annotations

import json
import logging
import subprocess
from datetime import datetime, timezone
from urllib.parse import urlparse

from src.config import get_config
from src.osint.dorks import load_dork_rubric, normalize_category, normalize_severity

log = logging.getLogger(__name__)

# Hard ceiling so a huge run can't spawn an unbounded agent session.
_MAX_HITS = 40


class DorkVerifyError(RuntimeError):
    """Raised when the Claude Code CLI is missing, times out, or returns an error."""


def _registrable(host: str) -> str:
    """Crude eTLD+1 — keep the last two labels. Good enough to bucket on/off target."""
    host = (host or "").lower().strip().lstrip(".")
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_on_target(url: str, target: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    t = target.lower().strip()
    return host == t or _registrable(host) == _registrable(t)


def _collect_confident(runs: list[dict]) -> list[dict]:
    """Flatten the confident (>=0.9) hits out of a dork run payload."""
    hits: list[dict] = []
    for d in runs or []:
        for r in (d.get("results") or []):
            if r.get("confident") and r.get("link"):
                hits.append({
                    "query": d.get("query", ""), "intent": d.get("intent", ""),
                    "title": r.get("title", ""), "link": r.get("link", ""),
                    "snippet": r.get("snippet", ""), "confidence": r.get("confidence"),
                })
    return hits


_VERIFY_PROMPT = """You are an OSINT verification analyst triaging Google-dork hits for a \
pentest recon report. For each candidate below, decide whether it is a GENUINE \
HIGH-VALUE finding (a real exposure worth an operator's time) versus a false positive \
(404, login wall, placeholder, generic mention, unrelated page).

Rules:
- Items marked [FETCH] — use the WebFetch tool to retrieve the URL and judge the ACTUAL \
content, not the snippet.
- Items marked [SNIPPET-ONLY] — do NOT fetch; judge only from the title/snippet given \
(out-of-scope for active retrieval).
- Only include items you assess as high-value in the output. Drop the rest.
- Be conservative: an exposed but empty/placeholder file is NOT high-value.
- Classify each item's "category": "login_portal" (a login / sign-in / admin / SSO \
page), "document" (a file or document — pdf, env, config, backup, spreadsheet, \
source, etc.), or "other" (anything else — exposed database, API, camera, git repo, …).

Candidates:
{candidates}

Respond with ONLY a JSON array (no prose, no markdown fences), one object per \
high-value item:
[{{"link": "<url>", "category": "login_portal|document|other", \
"severity": "<low|medium|high|critical>", \
"what_it_is": "<<=14 words>", "evidence": "<<=20 words, what you actually saw>", \
"recommend": "<<=14 words next step>", "fetched": <true|false>}}]
If NOTHING is high-value, respond with exactly: []"""


def _build_candidates(hits: list[dict], target: str, active: bool) -> tuple[str, int]:
    """Render the numbered candidate block; return (text, fetchable_count)."""
    lines: list[str] = []
    fetchable = 0
    for i, h in enumerate(hits, 1):
        on_target = _is_on_target(h["link"], target)
        may_fetch = active or not on_target
        if may_fetch:
            fetchable += 1
        tag = "[FETCH]" if may_fetch else "[SNIPPET-ONLY]"
        lines.append(
            f"{i}. {tag} {h['link']}\n   intent: {h['intent']}\n"
            f"   title: {h['title']}\n   snippet: {h['snippet']}")
    return "\n".join(lines), fetchable


def _parse_array(content: str) -> list[dict]:
    """Pull the JSON array out of the agent's final message, tolerating fences/prose."""
    content = (content or "").strip()
    start, end = content.find("["), content.rfind("]")
    if start == -1 or end == -1 or end < start:
        return []
    try:
        data = json.loads(content[start:end + 1])
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else []


def verify_dorks(target: str, runs: list[dict], active: bool = False) -> dict:
    """Verify confident dork hits with an agentic Claude Code (WebFetch) pass.

    Returns {findings:[...], verified_at, active, counts:{input,fetchable,high_value}}.
    Raises DorkVerifyError if the CLI is missing/errors/times out.
    """
    hits = _collect_confident(runs)[:_MAX_HITS]
    if not hits:
        return {"findings": [], "verified_at": datetime.now(timezone.utc).isoformat(),
                "active": active, "counts": {"input": 0, "fetchable": 0, "high_value": 0}}

    cfg = get_config()
    model = cfg.llm.model if cfg.llm.provider == "claude_code" else "sonnet"
    timeout = cfg.execution.timeout_seconds

    candidates, fetchable = _build_candidates(hits, target, active)
    prompt = load_dork_rubric() + "\n\n---\n\n" + _VERIFY_PROMPT.format(candidates=candidates)
    # Each fetch is ~1 agent turn; give headroom plus a floor.
    max_turns = max(12, fetchable * 3 + 6)

    cmd = ["claude", "-p", prompt, "--output-format", "json", "--model", model,
           "--allowedTools", "WebFetch", "--max-turns", str(max_turns)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise DorkVerifyError(
            "Claude Code binary 'claude' not found — install it and run `claude login`."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise DorkVerifyError(f"Claude Code verification timed out after {timeout}s") from exc
    if proc.returncode != 0:
        raise DorkVerifyError(
            f"Claude Code exited {proc.returncode}: {(proc.stderr or '').strip()[:500]}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise DorkVerifyError(
            f"Could not parse Claude Code output: {(proc.stdout or '').strip()[:300]}") from exc
    if data.get("is_error"):
        raise DorkVerifyError(f"Claude Code error: {str(data.get('result', ''))[:500]}")

    verdicts = _parse_array(str(data.get("result", "")))
    by_link = {h["link"]: h for h in hits}
    findings: list[dict] = []
    for v in verdicts:
        if not isinstance(v, dict):
            continue
        link = str(v.get("link", "")).strip()
        src = by_link.get(link, {})
        what = str(v.get("what_it_is", ""))[:160]
        findings.append({
            "link": link or src.get("link", ""),
            "title": src.get("title", ""),
            "query": src.get("query", ""),
            "intent": src.get("intent", ""),
            "category": normalize_category(v.get("category"), what, link),
            "severity": normalize_severity(v.get("severity")),
            "what_it_is": what,
            "evidence": str(v.get("evidence", ""))[:240],
            "recommend": str(v.get("recommend", ""))[:160],
            "fetched": bool(v.get("fetched")),
        })
    _SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}
    findings.sort(key=lambda f: _SEV.get(f["severity"], 4))

    return {
        "findings": findings,
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "active": active,
        "counts": {"input": len(hits), "fetchable": fetchable, "high_value": len(findings)},
    }
