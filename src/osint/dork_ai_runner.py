"""AI-only dork execution via Claude Code (no SerpAPI).

Alternative auto-run backend to [[dork_runner]] (SerpAPI + LLM judge). Here Claude
Code itself runs each dork using its WebSearch tool, then returns the genuinely
relevant results per query. No paid search API: it uses the Claude Code subscription.

Trade-off vs SerpAPI: no per-query billing, but WebSearch is less faithful to strict
Google operators (filetype:/inurl:/intext:) and slower (agentic). Output shape is
IDENTICAL to run_dorks() so the frontend, save-to-report, and verify steps are
backend-agnostic.
"""
from __future__ import annotations

import json
import logging
import subprocess

from src.config import get_config
from src.osint.dorks import (generate_dorks, DORK_CATEGORY_LABELS, load_dork_rubric,
                             normalize_category, normalize_severity)

log = logging.getLogger(__name__)

# A confident match: kept AND >= this. Mirrors dork_runner._CONFIDENT_THRESHOLD.
_CONFIDENT_THRESHOLD = 0.9
# Agentic search is slow/budget-heavy — cap how many queries one run may issue.
_MAX_QUERIES = 25


class DorkAIError(RuntimeError):
    """Raised when the Claude Code CLI is missing, times out, or returns an error."""


_PROMPT = """You are an OSINT recon analyst running Google dorks for an authorized \
pentest. For EACH numbered dork query below, use the WebSearch tool to run that exact \
query, then keep ONLY the results that genuinely match the query's intent (real \
matching resources — not pages that merely mention the keywords, and not generic \
boilerplate).

Queries:
{queries}

For every result you keep, give a confidence 0.0-1.0 that it genuinely matches the \
intent, and classify it:
- "category": "login_portal" (a login / sign-in / admin / SSO page), "document" (a \
file or document — pdf, env, config, backup, spreadsheet, source, etc.), or "other" \
(anything else — exposed database, API, camera, git repo, …).
- "severity": "critical" | "high" | "medium" | "low" | "info".

Respond with ONLY a JSON array (no prose, no markdown fences):
[{{"i": <query number>, "results": [{{"title": "", "link": "", "snippet": "", \
"reason": "<=12 words", "confidence": 0.0-1.0, \
"category": "login_portal|document|other", "severity": "critical|high|medium|low|info"}}]}}]
Include an object only for queries that have at least one kept result. If nothing \
matches anywhere, respond with exactly: []"""


def _parse_array(content: str) -> list:
    content = (content or "").strip()
    start, end = content.find("["), content.rfind("]")
    if start == -1 or end == -1 or end < start:
        return []
    try:
        data = json.loads(content[start:end + 1])
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else []


def _tier(conf) -> bool:
    return isinstance(conf, (int, float)) and conf >= _CONFIDENT_THRESHOLD


def run_dorks_ai(target: str, categories: list[str],
                 only_queries: set[str] | None = None) -> dict:
    """Run selected dorks via Claude Code's WebSearch. Returns the same structure as
    run_dorks(): {dorks:[{category, query, description, intent, results:[...]}],
    query_count, engine}. If `only_queries` is given, only those dork queries run.
    Raises DorkAIError on CLI failure."""
    dorks = generate_dorks(target, categories)
    if only_queries:
        dorks = [d for d in dorks if d["query"] in only_queries]
    dorks = dorks[:_MAX_QUERIES]
    if not dorks:
        return {"dorks": [], "query_count": 0, "engine": "claude_code"}

    cfg = get_config()
    model = cfg.llm.model if cfg.llm.provider == "claude_code" else "sonnet"
    timeout = max(cfg.execution.timeout_seconds, 300)

    intents = [DORK_CATEGORY_LABELS.get(d["category"], d["category"]) for d in dorks]
    qlines = "\n".join(f"{i + 1}. [{intents[i]}] {d['query']}" for i, d in enumerate(dorks))
    prompt = load_dork_rubric() + "\n\n---\n\n" + _PROMPT.format(queries=qlines)
    # Each query ~ 1 WebSearch turn; allow headroom for follow-up fetches.
    max_turns = max(20, len(dorks) * 3 + 6)

    cmd = ["claude", "-p", prompt, "--output-format", "json", "--model", model,
           "--allowedTools", "WebSearch,WebFetch", "--max-turns", str(max_turns)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise DorkAIError(
            "Claude Code binary 'claude' not found — install it and run `claude login`."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise DorkAIError(f"Claude Code dork run timed out after {timeout}s") from exc
    if proc.returncode != 0:
        raise DorkAIError(
            f"Claude Code exited {proc.returncode}: {(proc.stderr or '').strip()[:500]}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise DorkAIError(
            f"Could not parse Claude Code output: {(proc.stdout or '').strip()[:300]}") from exc
    if data.get("is_error"):
        raise DorkAIError(f"Claude Code error: {str(data.get('result', ''))[:500]}")

    verdicts = _parse_array(str(data.get("result", "")))
    by_index = {v["i"] - 1: v for v in verdicts
                if isinstance(v, dict) and isinstance(v.get("i"), int)}

    out: list[dict] = []
    for i, d in enumerate(dorks):
        intent = intents[i]
        raw_results = (by_index.get(i, {}) or {}).get("results") or []
        results = []
        for r in raw_results:
            if not isinstance(r, dict) or not r.get("link"):
                continue
            conf = r.get("confidence")
            title, link = str(r.get("title", "")), str(r.get("link", ""))
            results.append({
                "title": title, "link": link,
                "snippet": str(r.get("snippet", "")), "reason": str(r.get("reason", ""))[:120],
                "confidence": conf, "confident": _tier(conf),
                "category": normalize_category(r.get("category"), title, link),
                "severity": normalize_severity(r.get("severity")),
            })
        results.sort(key=lambda c: (c["confident"], c.get("confidence") or 0), reverse=True)
        out.append({**d, "intent": intent, "results": results})
    return {"dorks": out, "query_count": len(dorks), "engine": "claude_code"}
