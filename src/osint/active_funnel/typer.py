"""AI site-type classifier for the active funnel.

One LLM pass over the alive cohort's TEXT fingerprint (hostname, page title, server
banner, detected technologies, login hint) labels each host with a curated site type +
confidence. Confident labels auto-apply as `ai_type` and feed the EASM score; the
operator's manual `operator_type` always overrides. Text-only (no screenshot) so it works
with any configured provider — the screenshot/vision path is a later slice.

Pure orchestration with an injectable `invoke`, so classification is unit-testable offline.
"""
from __future__ import annotations

import json
from typing import Awaitable, Callable, Optional

from src.osint.active_funnel.model import Funnel
from src.osint.active_funnel.scoring import SITE_TYPES, score_node

Invoke = Callable[[str], Awaitable[str]]

# Lowercase → canonical-case label, so a model that lowercases still maps cleanly.
_ALLOWED: dict[str, str] = {t.lower(): t for t in SITE_TYPES}

_PROMPT = """You are triaging web hosts found during AUTHORIZED security recon. Classify \
each host into EXACTLY ONE of these site types, using ONLY the signals provided:
{labels}
If the signals don't clearly point to one type, use "Unknown".

Each host may carry a "name_hint" — a category guessed from its hostname alone (e.g. a
name like api-uat suggests dev/api). Treat it as a helpful prior, NOT ground truth: let
the title/server/tech override it when they clearly disagree.

Return ONLY a JSON array — one object per host, no prose:
[{{"host": "<host>", "type": "<one label above, or Unknown>", "confidence": <0.0-1.0>}}]
confidence is how sure you are (1.0 = certain). Do not invent hosts.

Hosts:
{rows}"""


def _fingerprint(node) -> dict:
    """The compact text signals we hand the model for one host, including the deterministic
    hostname-derived role (a cheap, reliable prior the model would otherwise have to guess)."""
    from src.osint.subdomain_cat import infer_role
    d = node.data
    role, _prio = infer_role(node.value)
    fp = {
        "host": node.value,
        "title": (d.get("title") or "")[:120],
        "server": (d.get("server") or "")[:80],
        "tech": (d.get("technologies") or [])[:12],
        "login": bool(d.get("login_panel")),
        "status": d.get("http_status"),
    }
    if role != "unknown":
        fp["name_hint"] = role
    products = [f.get("product") for f in (d.get("fingerprints") or []) if f.get("product")]
    if products:                             # recognized products — a strong classifier prior
        fp["product"] = ", ".join(dict.fromkeys(products))
    return fp


def build_prompt(rows: list[dict]) -> str:
    labels = "\n".join(f"- {t}" for t in SITE_TYPES)
    return _PROMPT.format(labels=labels, rows=json.dumps(rows, ensure_ascii=False))


def parse_response(text: str) -> dict[str, tuple[str, float]]:
    """Parse the model's JSON array into {host_lower: (canonical_label, confidence)},
    keeping only rows whose type is an allowed label. Tolerates prose around the JSON."""
    try:
        arr = json.loads(text[text.index("["):text.rindex("]") + 1])
    except (ValueError, TypeError):
        return {}
    out: dict[str, tuple[str, float]] = {}
    for o in arr if isinstance(arr, list) else []:
        if not isinstance(o, dict):
            continue
        host = str(o.get("host") or "").strip().lower()
        label = _ALLOWED.get(str(o.get("type") or "").strip().lower())
        if not host or not label:                       # unknown/blank/invalid → skip
            continue
        try:
            conf = float(o.get("confidence"))
        except (TypeError, ValueError):
            conf = 0.0
        out[host] = (label, max(0.0, min(1.0, conf)))
    return out


async def _default_invoke(prompt: str) -> str:
    from langchain_core.messages import HumanMessage
    from src.llm.provider import get_chat_model
    resp = await get_chat_model().ainvoke([HumanMessage(content=prompt)])
    return str(resp.content)


async def classify_types(funnel: Funnel, *, invoke: Optional[Invoke] = None,
                         threshold: float = 0.65,
                         only: Optional[set[str]] = None) -> dict:
    """Classify alive nodes' site type in one LLM pass. A label at/above `threshold`
    auto-applies (`ai_type.applied = True`) and re-scores the node; a weaker guess is
    stored for display only. The operator's manual type is never overwritten. `only` scopes
    the pass to a hand-picked subset of hosts (else the whole alive cohort). Returns
    {classified, applied, hosts} (or {error} if the model call failed)."""
    invoke = invoke or _default_invoke
    only = set(only) if only is not None else None
    # Only classify hosts we actually have text signal for (past liveness/visual).
    nodes = [n for n in funnel.alive_nodes()
             if (n.data.get("title") or n.data.get("server") or n.data.get("technologies"))
             and (only is None or n.value in only)]
    if not nodes:
        return {"classified": 0, "applied": 0, "hosts": 0}
    try:
        text = await invoke(build_prompt([_fingerprint(n) for n in nodes]))
    except Exception as exc:
        # Redact at source — the route surfaces result["error"] to the client and a provider
        # auth error can embed the API key (mirrors regenerate_commands).
        from src.safeguards.redact import redact_command
        return {"error": redact_command(str(exc))[:160], "classified": 0, "applied": 0, "hosts": len(nodes)}

    labels = parse_response(text)
    applied = 0
    for n in nodes:
        got = labels.get(n.value.lower())
        if not got:
            continue
        label, conf = got
        entry = {"type": label, "confidence": round(conf, 2)}
        if conf >= threshold:
            entry["applied"] = True
            applied += 1
        n.data["ai_type"] = entry
        # Re-score whenever an applied AI type could change signals — but only if the
        # operator hasn't set their own type (theirs wins and is already scored).
        if entry.get("applied") and not (n.data.get("operator_type") or "").strip():
            score, breakdown = score_node(n.value, n.data)
            n.data["score"] = score
            n.data["score_breakdown"] = breakdown
    return {"classified": len(labels), "applied": applied, "hosts": len(nodes)}
