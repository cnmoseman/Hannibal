"""Web research retrieval for the chat's Research mode.

Searches the web — SerpAPI (Google) when a `serpapi_api_key` is configured, else a
keyless DuckDuckGo HTML fallback — then fetches the top result pages reduced to readable
text. This is PURE retrieval; the LLM synthesis-with-citations happens in the graph's
`research_node`. Synchronous on purpose: the graph's nodes run blocking I/O (like the
existing `model.invoke` calls), so a plain `httpx.Client` matches that model.

OPSEC: requests egress directly from the engagement host (rotated browser UAs for
politeness, not anonymity). Meant for general research — CVEs, tech, vendors — not for
touching target infrastructure.
"""
from __future__ import annotations

import html as _html
import logging
import re
from urllib.parse import parse_qs, unquote, urlparse

import httpx

from src.osint.http_client import browser_headers

log = logging.getLogger(__name__)

_TIMEOUT = httpx.Timeout(20.0)
_SERPAPI_URL = "https://serpapi.com/search.json"
_DDG_URL = "https://html.duckduckgo.com/html/"


def _redact(exc: Exception) -> str:
    """httpx errors embed the full request URL, including SerpAPI's ?api_key=. Scrub it
    before the message reaches the logs."""
    return re.sub(r"(api_key=)[^&\s'\"]+", r"\1<redacted>", str(exc))


def _serpapi_key() -> str:
    """SerpAPI key from the credential store / env, or '' if unset."""
    try:
        from src.osint.breach import _load_creds
        from src.osint.api_services import field_value
        return field_value("serpapi_api_key", _load_creds())
    except Exception:  # credential store unavailable — fall back to keyless search
        return ""


# ── search ────────────────────────────────────────────────────────────────────────

def web_search(query: str, num: int = 6) -> list[dict]:
    """Return up to `num` results as [{title, link, snippet}]. SerpAPI first (if keyed),
    else DuckDuckGo. Never raises — returns [] on total failure."""
    key = _serpapi_key()
    if key:
        try:
            res = _search_serpapi(query, key, num)
            if res:
                return res
        except Exception as exc:
            log.warning("SerpAPI search failed (%s) — falling back to DuckDuckGo", _redact(exc))
    try:
        return _search_ddg(query, num)
    except Exception as exc:
        log.warning("DuckDuckGo search failed: %s", exc)
        return []


def _search_serpapi(query: str, key: str, num: int) -> list[dict]:
    params = {"engine": "google", "q": query, "num": str(num), "api_key": key}
    r = httpx.get(_SERPAPI_URL, params=params, timeout=_TIMEOUT)
    r.raise_for_status()
    out = []
    for it in (r.json().get("organic_results") or [])[:num]:
        link = it.get("link") or ""
        if link:
            out.append({"title": it.get("title", ""), "link": link,
                        "snippet": it.get("snippet", "")})
    return out


def _ddg_unwrap(href: str) -> str:
    """DuckDuckGo wraps result links as //duckduckgo.com/l/?uddg=<encoded>; unwrap it."""
    if "uddg=" in href:
        q = parse_qs(urlparse(href).query)
        if q.get("uddg"):
            return unquote(q["uddg"][0])
    return href if href.startswith("http") else ("https:" + href if href.startswith("//") else href)


def _search_ddg(query: str, num: int) -> list[dict]:
    r = httpx.post(_DDG_URL, data={"q": query}, headers=browser_headers(),
                   timeout=_TIMEOUT, follow_redirects=True)
    r.raise_for_status()
    body = r.text
    out: list[dict] = []
    # Result block: an anchor with class result__a (title+link), optional result__snippet.
    for m in re.finditer(
        r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>'
        r'(?:.*?<a[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</a>)?',
        body, re.S | re.I,
    ):
        link = _ddg_unwrap(_html.unescape(m.group(1)))
        if not link.startswith("http"):
            continue
        out.append({"title": _strip_tags(m.group(2)), "link": link,
                    "snippet": _strip_tags(m.group(3) or "")})
        if len(out) >= num:
            break
    return out


# ── fetch + extract ─────────────────────────────────────────────────────────────────

def _strip_tags(s: str) -> str:
    return re.sub(r"\s+", " ", _html.unescape(re.sub(r"(?s)<[^>]+>", " ", s or ""))).strip()


def _html_to_text(body: str) -> str:
    body = re.sub(r"(?is)<(script|style|noscript|svg|head|nav|footer)[^>]*>.*?</\1>", " ", body)
    text = re.sub(r"(?s)<[^>]+>", " ", body)
    return re.sub(r"\s+", " ", _html.unescape(text)).strip()


def fetch_readable(url: str, max_chars: int = 3000) -> str:
    """Fetch a URL and return readable text (HTML stripped), truncated. '' on failure."""
    try:
        r = httpx.get(url, headers=browser_headers(), timeout=_TIMEOUT, follow_redirects=True)
        r.raise_for_status()
    except Exception as exc:
        log.info("research fetch failed for %s: %s", url, exc)
        return ""
    ctype = r.headers.get("content-type", "").lower()
    if "html" not in ctype and "text" not in ctype:
        return ""
    return _html_to_text(r.text)[:max_chars]


# ── orchestration ───────────────────────────────────────────────────────────────────

def research(query: str, *, max_results: int = 6, fetch_k: int = 3,
             per_page_chars: int = 3000) -> dict:
    """Search the web for `query`, fetch the top `fetch_k` pages, and return a structure
    the research node turns into a grounded, cited answer:

        {query, results:[{title,link,snippet}], sources:[{n,title,url,snippet,text}]}
    """
    results = web_search(query, max_results)
    sources = []
    for i, r in enumerate(results[:fetch_k], 1):
        text = fetch_readable(r["link"], per_page_chars) if r.get("link") else ""
        sources.append({"n": i, "title": r.get("title", ""), "url": r.get("link", ""),
                        "snippet": r.get("snippet", ""), "text": text})
    return {"query": query, "results": results, "sources": sources}
