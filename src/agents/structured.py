"""Structured-query path — Layer 2a of engagement memory (ADR 0007/0009).

Countable/enumerable questions ("how many alive hosts", "which hosts had 8080 open", "list the
criticals") are answered by **bounded, parameterized SQL over the live source tables** — never
by the embedding index. This is exact, unbounded, cheap, and always current, so a count and a
subsequent list can't disagree (ADR 0009).

Two hard rules (ADR 0007):
  - **No free-form/LLM SQL.** Only the fixed intents below run; a new question shape is a new
    intent, added deliberately. This keeps the live DB off the injection surface.
  - **Deterministic count rendering.** The exact total is rendered here as a literal the model
    echoes, not raw rows for it to tally — so a bounded sample can never be laundered into a
    false "there are N" (rule c). `render_count` always states the true total and flags when
    only a sample is shown.

`answer()` returns the rendered string, or None when no intent matches (the router then falls
back to the digest + semantic path).
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import Any, Callable, Optional

from src.agents.digest import node_ports

# How many example values to name inline before we defer the rest to the tab.
_SAMPLE_CAP = 15

# Question shape: a "collection" verb co-occurring with a data noun. Mirrors the analyst-route
# vocabulary so the two stay in sync, but here it gates the EXACT path.
_COUNT_TRIGGERS = ("how many", "which ", "list ", "count ", "what are the", "show me the",
                   "do we have", "did we find", "are there", "how much")


def _has_trigger(text: str) -> bool:
    return any(t in text for t in _COUNT_TRIGGERS)


# ── honesty renderer (ADR 0007 rule c) ────────────────────────────────────────

def render_count(total: int, noun: str, samples: Optional[list[str]] = None,
                 tab_hint: str = "tab") -> str:
    """Render an exact-count answer with truncation honesty. The total is always literal; when
    only a subset is named, the true total AND the fact that it's a sample are stated, so the
    model can never imply completeness it lacks."""
    samples = [s for s in (samples or []) if s]
    if total == 0:
        return f"0 {noun} — none found."
    shown = samples[:_SAMPLE_CAP]
    # Honesty triggers whenever fewer names are shown than the true total — whether the caller
    # passed a pre-capped sample or the cap here trims it. The total is always the literal.
    if shown and len(shown) < total:
        return (f"{total} {noun} (showing {len(shown)}; full list in the {tab_hint}): "
                f"{', '.join(shown)}.")
    if shown:
        return f"{total} {noun}: {', '.join(shown)}."
    return f"{total} {noun}."


# ── intents ───────────────────────────────────────────────────────────────────

def _loads(blob: Any) -> Any:
    try:
        return json.loads(blob) if blob else {}
    except (ValueError, TypeError):
        return {}


_EXPLICIT_PORT_RE = re.compile(r"\bport\s*(\d{1,5})\b")
_BARE_NUM_RE = re.compile(r"\b(\d{2,5})\b")
_DOTTED_QUAD_RE = re.compile(r"\d+\.\d+")   # an IP/CIDR is present → bare numbers are octets

# Property qualifiers that turn "hosts" into "hosts WITH some attribute" — these must NOT be
# handled by the plain alive-host-count intent, or it would answer the wrong question.
_HOST_PROPERTY_CUES = ("port", "open", "running", "have ", "with ", "smb", "http", "ssh",
                       "ftp", "rdp", "service", "tech", "cve", "vuln", "banner", "title")


def _extract_port(text: str) -> Optional[int]:
    """The port a question is asking about, or None when it can't be determined SAFELY. An
    explicit 'port N' always wins; a bare number is used only when no IP/CIDR is present (so
    '192.0.2.0/24' is never misread as 'port 192'). Returning None lets the router defer to the
    semantic path rather than emit a confident wrong count (ADR 0007)."""
    m = _EXPLICIT_PORT_RE.search(text)
    if m:
        return int(m.group(1))
    if _DOTTED_QUAD_RE.search(text):
        return None
    m = _BARE_NUM_RE.search(text)
    return int(m.group(1)) if m else None


def _hosts_by_port_matches(text: str) -> bool:
    return (_has_trigger(text) and "host" in text and ("port" in text or "open" in text)
            and _extract_port(text) is not None)


def _hosts_by_port(engagement_id: str, conn: sqlite3.Connection, text: str) -> Optional[str]:
    """'which hosts have port 8080 open', 'what hosts had 445'."""
    if not _hosts_by_port_matches(text):
        return None
    port = _extract_port(text)
    if port is None:
        return None
    rows = conn.execute(
        "SELECT value, data_json FROM active_funnel_nodes WHERE engagement_id=? "
        "AND eliminated_stage IS NULL ORDER BY value", (engagement_id,),
    ).fetchall()
    hits = [r["value"] for r in rows if port in node_ports(_loads(r["data_json"]))]
    return render_count(len(hits), f"alive hosts with port {port} open", hits,
                        tab_hint="Active funnel tab")


def _alive_hosts_matches(text: str) -> bool:
    if not _has_trigger(text):
        return False
    if "alive" in text or "live host" in text:
        return True
    # Plain "hosts" question — but only when it isn't really about hosts-with-some-property.
    return "host" in text and not any(cue in text for cue in _HOST_PROPERTY_CUES)


def _alive_hosts(engagement_id: str, conn: sqlite3.Connection, text: str) -> Optional[str]:
    """'how many alive hosts', 'list the live hosts', 'how many hosts do we have'."""
    if not _alive_hosts_matches(text):
        return None
    rows = conn.execute(
        "SELECT value FROM active_funnel_nodes WHERE engagement_id=? AND eliminated_stage IS NULL "
        "ORDER BY value", (engagement_id,),
    ).fetchall()
    values = [r["value"] for r in rows]
    return render_count(len(values), "alive hosts", values, tab_hint="Active funnel tab")


_BANDS = ("critical", "high", "medium", "low", "info")
_BAND_ALIASES = {"crit": "critical", "criticals": "critical", "highs": "high",
                 "mediums": "medium", "lows": "low", "med": "medium"}


def _band_in(text: str) -> Optional[str]:
    for alias, band in _BAND_ALIASES.items():
        if re.search(rf"\b{alias}\b", text):
            return band
    for band in _BANDS:
        if re.search(rf"\b{band}\b", text):
            return band
    return None


def _findings_matches(text: str) -> bool:
    return _has_trigger(text) and ("finding" in text or "vuln" in text)


def _findings_by_severity(engagement_id: str, conn: sqlite3.Connection, text: str) -> Optional[str]:
    """'how many critical findings', 'list the highs', 'how many findings'. Filters to a named
    severity band when one is present, else counts all findings."""
    if not _findings_matches(text):
        return None
    band = _band_in(text)
    if band:
        rows = conn.execute(
            "SELECT title FROM findings WHERE engagement_id=? AND LOWER(severity)=? ORDER BY id",
            (engagement_id, band),
        ).fetchall()
        return render_count(len(rows), f"{band} findings", [r["title"] for r in rows],
                            tab_hint="Findings tab")
    rows = conn.execute(
        "SELECT title FROM findings WHERE engagement_id=? ORDER BY id", (engagement_id,),
    ).fetchall()
    return render_count(len(rows), "findings", [r["title"] for r in rows], tab_hint="Findings tab")


# Each intent is (pure text matcher, SQL runner). Most-specific first: the first matcher that
# fires owns the question. The matcher is pure so the router can decide WITHOUT touching the DB,
# and so a question no intent can answer is never routed here (it falls to the semantic path).
_INTENTS: tuple[tuple[Callable[[str], bool],
                      Callable[[str, sqlite3.Connection, str], Optional[str]]], ...] = (
    (_hosts_by_port_matches, _hosts_by_port),
    (_findings_matches, _findings_by_severity),
    (_alive_hosts_matches, _alive_hosts),
)


def matches(question: str) -> bool:
    """True only when some intent can actually answer this question (used by the router). Precise
    by design: a count-shaped question no intent handles is NOT claimed here — it belongs to the
    semantic path (ADR 0007: router fails toward digest+semantic, never a wrong exact answer)."""
    t = (question or "").strip().lower()
    return bool(t) and any(m(t) for m, _ in _INTENTS)


def answer(engagement_id: str, question: str, conn: Optional[sqlite3.Connection] = None) -> Optional[str]:
    """Answer `question` from live SQL, or None when no intent matches."""
    t = (question or "").strip().lower()
    if not t:
        return None

    def _run(c: sqlite3.Connection) -> Optional[str]:
        for matcher, runner in _INTENTS:
            if matcher(t):
                out = runner(engagement_id, c, t)
                if out is not None:
                    return out
        return None

    if conn is not None:
        return _run(conn)
    from src.database import get_conn
    with get_conn() as c:
        return _run(c)
