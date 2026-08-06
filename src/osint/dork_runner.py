"""Automated Google-dork execution + relevance filtering for the OSINT Dorks tab.

Opt-in companion to the manual dork generator. When enabled, runs the selected
dork queries through SerpAPI (real Google SERP — full operator support), applies
a cheap deterministic prefilter, then an LLM relevance judge, and returns a
ranked, reason-annotated shortlist per dork.

Snippet-only by design: it judges the SERP title+snippet and never fetches the
candidate pages, which keeps it fast and free of any browser dependency.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re

import httpx

from src.llm.provider import get_chat_model
from src.osint.api_services import field_value
from src.osint.dorks import (generate_dorks, DORK_CATEGORY_LABELS, load_dork_rubric,
                             normalize_category, normalize_severity, infer_category)

log = logging.getLogger(__name__)

_SERPAPI_URL = "https://serpapi.com/search.json"
_TIMEOUT = httpx.Timeout(30.0)

# Fail-safe threshold: below this the judge's verdict is treated as "unsure", and we
# surface the URL anyway rather than hiding it. Tune here.
_CONFIDENT_THRESHOLD = 0.9

# Cheap prefilter: short snippets that are almost always policy/boilerplate noise.
_BOILERPLATE_RE = re.compile(
    r"\b(privacy policy|cookie policy|terms of (service|use)|all rights reserved|"
    r"we value your privacy|consent preferences)\b",
    re.I,
)


async def _serpapi_search(query: str, api_key: str, num: int) -> list[dict]:
    """Run one dork query through SerpAPI; return [{title, link, snippet}]."""
    params = {"engine": "google", "q": query, "num": str(num), "api_key": api_key}
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        resp = await client.get(_SERPAPI_URL, params=params)
        resp.raise_for_status()
        data = resp.json()
    if data.get("error"):
        raise RuntimeError(data["error"])
    out: list[dict] = []
    for r in data.get("organic_results", []):
        link = r.get("link") or ""
        if link:
            out.append({"title": r.get("title", ""), "link": link,
                        "snippet": r.get("snippet", "") or ""})
    return out


def _prefilter(results: list[dict]) -> list[dict]:
    """Dedupe by URL and drop empty/boilerplate rows before LLM judging."""
    seen: set[str] = set()
    kept: list[dict] = []
    for r in results:
        link = r["link"].split("#")[0].rstrip("/")
        if link in seen:
            continue
        seen.add(link)
        if not f"{r.get('title','')}{r.get('snippet','')}".strip():
            continue
        snippet = r.get("snippet", "")
        if _BOILERPLATE_RE.search(snippet) and len(snippet) < 180:
            continue
        kept.append(r)
    return kept


_JUDGE_PROMPT = """You are filtering Google search results for an OSINT recon analyst.

The analyst ran a Google dork hunting for: {intent}
Dork query: {query}

For EACH numbered result below, decide whether it GENUINELY matches that intent —
i.e. it is actually the kind of resource the dork hunts for, NOT a page that merely
mentions the keywords in passing or is generic boilerplate.

Also classify each result:
- "category": "login_portal" (a login / sign-in / admin / SSO page), "document" (a
  file or document — pdf, env, config, backup, spreadsheet, source, etc.), or "other"
  (anything else — exposed database, API, camera, git repo, …).
- "severity": "critical" | "high" | "medium" | "low" | "info".

Results:
{results}

Respond with ONLY a JSON array, one object per result, in order:
[{{"i": <number>, "keep": <true|false>, "reason": "<=12 words>", "confidence": <0.0-1.0>, "category": "login_portal|document|other", "severity": "critical|high|medium|low|info"}}]
No prose, no markdown fences."""


def _parse_verdicts(content: str) -> list[dict]:
    """Pull the JSON array out of an LLM response, tolerating fences/prose."""
    content = content.strip()
    start, end = content.find("["), content.rfind("]")
    if start == -1 or end == -1 or end < start:
        return []
    return json.loads(content[start:end + 1])


def _tier(keep: bool, conf) -> bool:
    """A result is a 'confident' match only if kept AND >= the threshold."""
    return bool(keep) and isinstance(conf, (int, float)) and conf >= _CONFIDENT_THRESHOLD


async def _judge(intent: str, query: str, candidates: list[dict], model) -> list[dict]:
    """LLM relevance judge. NEVER drops a result (fail-safe): every candidate is
    returned annotated with reason/confidence and a `confident` flag (kept AND
    >= threshold). Confident matches sort first. Fails open (all unsure) on error."""
    if not candidates:
        return []
    lines = [f"{i}. {c.get('title','')}\n   {c.get('link','')}\n   {c.get('snippet','')}"
             for i, c in enumerate(candidates)]
    prompt = (load_dork_rubric() + "\n\n---\n\n"
              + _JUDGE_PROMPT.format(intent=intent, query=query, results="\n".join(lines)))
    from langchain_core.messages import HumanMessage
    try:
        resp = await asyncio.get_event_loop().run_in_executor(
            None, lambda: model.invoke([HumanMessage(content=prompt)])
        )
        verdicts = _parse_verdicts(resp.content)
    except Exception as exc:
        log.warning("Dork judge failed (%s) — surfacing all candidates as unsure", exc)
        return [{**c, "reason": "", "confidence": None, "confident": False,
                 "category": infer_category(c.get("title", ""), c.get("link", "")),
                 "severity": "info"} for c in candidates]

    by_index = {v["i"]: v for v in verdicts if isinstance(v.get("i"), int)}
    annotated: list[dict] = []
    for i, c in enumerate(candidates):
        v = by_index.get(i, {})
        conf = v.get("confidence")
        annotated.append({**c, "reason": str(v.get("reason", ""))[:120],
                          "confidence": conf, "confident": _tier(v.get("keep"), conf),
                          "category": normalize_category(v.get("category"), c.get("title", ""), c.get("link", "")),
                          "severity": normalize_severity(v.get("severity"))})
    # Confident matches first, then by confidence descending.
    annotated.sort(key=lambda c: (c["confident"], c.get("confidence") or 0), reverse=True)
    return annotated


async def run_dorks(target: str, categories: list[str], creds: dict,
                    max_per_dork: int = 25, only_queries: set[str] | None = None) -> dict:
    """Execute the selected dorks via SerpAPI and return judged results per dork.

    If `only_queries` is given, only dorks whose query string is in that set run
    (lets the operator hand-pick individual dorks, not just whole categories).

    Returns {dorks: [{category, query, description, intent, results:[...]}],
             query_count: N}. Raises RuntimeError if no SerpAPI key is configured.
    """
    api_key = field_value("serpapi_api_key", creds)
    if not api_key:
        raise RuntimeError("SerpAPI key not configured")
    max_per_dork = max(1, min(max_per_dork, 50))

    dorks = generate_dorks(target, categories)
    if only_queries:
        dorks = [d for d in dorks if d["query"] in only_queries]
    model = get_chat_model()
    out: list[dict] = []
    for d in dorks:
        intent = DORK_CATEGORY_LABELS.get(d["category"], d["category"])
        try:
            raw = await _serpapi_search(d["query"], api_key, max_per_dork)
        except Exception as exc:
            log.warning("SerpAPI search failed for %r: %s", d["query"], exc)
            out.append({**d, "intent": intent, "results": [], "error": str(exc)})
            continue
        results = await _judge(intent, d["query"], _prefilter(raw), model)
        out.append({**d, "intent": intent, "results": results})
    return {"dorks": out, "query_count": len(dorks)}
