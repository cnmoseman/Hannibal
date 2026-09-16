"""Agentic AI judge for owner attribution — grounded in a skill, with live PASSIVE web access.

When the operator turns the AI judge ON it becomes the PRIMARY verdict (the deterministic
engine in attribution.py still runs and its signals stay visible for audit, but the AI's
call is what the panel shows). The judge is an agent that follows the ownership-attribution
methodology in `skills/ownership-attribution/SKILL.md`: it looks the candidate up on the
live internet — DNS-over-HTTPS, registry RDAP, Certificate Transparency, IP/ASN intel,
WHOIS mirrors, web search — correlates the answers, and returns a verdict + confidence +
the sources it used.

All web access goes through `attribution_web` (allowlisted passive sources; never the
target host; audited). The model call and the two web tools are injected, so the whole
agent loop is unit-testable offline by scripting the model's replies.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Awaitable, Callable, Optional

log = logging.getLogger(__name__)

# Panel verdicts (string literals to avoid importing attribution.py — it imports us).
VERIFIED = "verified"
NEEDS_REVIEW = "needs_review"
NO_MATCH = "no_match"

MAX_STEPS = 8                       # web actions before the judge must commit to a verdict
_SKILL: Optional[str] = None

# The skill's verdict vocabulary → the panel's three states.
_TO_PANEL = {
    "owned": VERIFIED, "operated": VERIFIED,
    "affiliated": NEEDS_REVIEW, "uncertain": NEEDS_REVIEW, "needs_review": NEEDS_REVIEW,
    "unrelated": NO_MATCH, "unregistered": NO_MATCH, "no_evidence": NO_MATCH, "unknown": NEEDS_REVIEW,
}
_VERDICTS = set(_TO_PANEL)

Invoke = Callable[[str], Awaitable[str]]
Fetch = Callable[..., Awaitable[str]]
Search = Callable[..., Awaitable[str]]


def to_panel(skill_verdict: str) -> str:
    """Map a skill verdict word (owned/operated/affiliated/unrelated/unregistered) to the
    panel's verified/needs_review/no_match. Unknown words fall back to needs_review."""
    return _TO_PANEL.get((skill_verdict or "").strip().lower(), NEEDS_REVIEW)


def _skill() -> str:
    """The ownership-attribution methodology, cached. Empty string if the file is missing
    (the judge still runs, just ungrounded)."""
    global _SKILL
    if _SKILL is None:
        try:
            _SKILL = (Path(__file__).parent / "skills" / "ownership-attribution"
                      / "SKILL.md").read_text(encoding="utf-8")
        except OSError:
            _SKILL = ""
    return _SKILL


async def _default_invoke(prompt: str) -> str:
    from langchain_core.messages import HumanMessage
    from src.config import get_config
    from src.llm.provider import get_chat_model
    model = get_chat_model(get_config())
    resp = await model.ainvoke([HumanMessage(content=prompt)])
    content = getattr(resp, "content", resp)
    return content if isinstance(content, str) else str(content)


def _record_facts(record: dict) -> str:
    """A compact rendering of the registration data the deterministic engine already fetched,
    handed to the judge as a starting point so it needn't re-fetch the basics."""
    if not record or not record.get("found"):
        return "(no registration data pre-fetched — look it up yourself)"
    contacts = record.get("contacts") or {}
    orgs = []
    for role in ("registrant", "administrative", "technical"):
        c = contacts.get(role) or {}
        org = c.get("org") or c.get("name")
        if org:
            orgs.append(f"{role}: {org}")
    emails = ", ".join((record.get("emails") or [])[:5]) or "none"
    ns = ", ".join((record.get("nameservers") or [])[:6]) or "none"
    server = record.get("source_server") or "rdap"
    base = (f"registrant/contacts: {'; '.join(orgs) or 'redacted/none'}; "
            f"emails: {emails}; nameservers: {ns} [via {server}]")
    # Network-ownership context — registry data about who owns the AS the candidate's
    # IP sits on. Grounds the judge with authoritative RIR/IRR evidence separate from
    # the domain-registration side (which is often GDPR-redacted).
    as_rec = record.get("as_owner") or {}
    if as_rec.get("asn"):
        label = as_rec.get("as_name") or as_rec.get("descr") or ""
        src = as_rec.get("source_server") or "rir"
        base += (f"; netblock owner: AS{as_rec['asn']} '{label}' [via {src}]")
    return base


_PROTOCOL = (
    "You are judging whether ONE candidate domain belongs to the target organization, using the "
    "methodology above. You have LIVE, PASSIVE web access through two actions. Reply with EXACTLY "
    "ONE action per turn — a single line, nothing before or after it:\n\n"
    "  SEARCH <query>          web search; returns titles / links / snippets\n"
    "  FETCH <url>             GET a passive intel/registry URL (DNS-over-HTTPS dns.google, registry "
    "RDAP, crt.sh / certspotter, ipinfo.io, api.whois.vu, viewdns.info, data.iana.org). You may NOT "
    "fetch the candidate's or the target's own websites — that would break passive-only; ask a third "
    "party ABOUT them instead (e.g. crt.sh/?q=<domain>).\n"
    "  VERDICT {json}          your final answer, once the evidence is enough\n\n"
    "VERDICT json (and nothing else on the line):\n"
    '{"verdict":"owned|operated|affiliated|unrelated|unregistered","confidence":<0..1>,'
    '"reason":"<=25 words","sources":["<url you used>", ...]}\n\n'
    "Reasoning rules: registrar is NOT the owner; a cloud/CDN/ISP hosting IP is NOT the owner; "
    "corroborate a definitive claim with a 2nd independent source; separate observed from inferred. "
    f"Take at most {MAX_STEPS} actions, then you MUST emit VERDICT."
)


def _build_system(identity, domain: str, record: dict) -> str:
    names = ", ".join(dict.fromkeys(getattr(identity, "names", []))) or "(unknown)"
    domains = ", ".join(sorted(getattr(identity, "domains", set()))) or "(none)"
    skill = _skill()
    preamble = (skill + "\n\n---\n\n") if skill else ""
    return (
        preamble + _PROTOCOL + "\n\n"
        f"Target organization name(s): {names}\n"
        f"Known domains the target owns: {domains}\n"
        f"CANDIDATE TO JUDGE: {domain}\n"
        f"Registration already pulled: {_record_facts(record)}\n"
    )


_ACTION_RE = re.compile(r"(?im)^\s*(SEARCH|FETCH|VERDICT)\b[:\s]*(.*)$")


def _parse_action(raw: str) -> tuple[str, str]:
    """Pull the first SEARCH/FETCH/VERDICT action out of a model reply. Returns (kind, arg)
    with kind lowercased, or ('', '') when nothing recognizable is present."""
    if not raw:
        return "", ""
    m = _ACTION_RE.search(raw)
    if not m:
        return "", ""
    kind = m.group(1).lower()
    arg = m.group(2).strip()
    if kind == "verdict":
        # keep everything from the '{' so a multi-line JSON object survives
        brace = raw.find("{", m.start())
        if brace != -1:
            arg = raw[brace:].strip()
    return kind, arg


def _parse_verdict(arg: str) -> Optional[dict]:
    m = re.search(r"\{.*\}", arg or "", re.DOTALL)
    if not m:
        return None
    try:
        o = json.loads(m.group(0))
    except (ValueError, TypeError):
        return None
    verdict = str(o.get("verdict") or "").strip().lower()
    if verdict not in _VERDICTS:
        return None
    try:
        conf = max(0.0, min(1.0, float(o.get("confidence"))))
    except (TypeError, ValueError):
        conf = 0.0
    sources = [str(s)[:200] for s in (o.get("sources") or []) if s][:8]
    return {"verdict": verdict, "confidence": round(conf, 2),
            "reason": str(o.get("reason") or "")[:240], "sources": sources,
            "panel": to_panel(verdict)}


async def judge(domain: str, identity, *, record: Optional[dict] = None,
                invoke: Optional[Invoke] = None, fetch: Optional[Fetch] = None,
                search: Optional[Search] = None, max_steps: int = MAX_STEPS) -> Optional[dict]:
    """Run the agentic web judge on ONE candidate. On success returns
    {verdict, confidence, reason, sources, panel} (verdict = skill vocab, panel = the mapped
    verified/needs_review/no_match). When the AI leg produces NOTHING — the model call raised,
    or it never emitted a valid verdict — returns a FAILURE marker {ai_judge_failed: True,
    reason: ...} (never a bare None), so the caller/UI can show that the AI leg produced no
    result instead of silently presenting the rules-only verdict as if the AI had confirmed it.
    A failure marker has no `panel`, so it is never mistaken for a real verdict.

    Best-effort and offline-testable: `invoke` (model), `fetch`, and `search` are injected.
    Web access is passive-only and refuses to touch the candidate/target hosts directly."""
    invoke = invoke or _default_invoke
    if fetch is None or search is None:
        from src.osint import attribution_web
        fetch = fetch or attribution_web.passive_fetch
        search = search or attribution_web.passive_search

    forbid = set(getattr(identity, "domains", set())) | {domain}
    system = _build_system(identity, domain, record or {})
    transcript = ""

    for step in range(1, max_steps + 1):
        prompt = f"{system}\n{transcript}\nAction {step}/{max_steps}: "
        try:
            raw = await invoke(prompt)
        except Exception as exc:
            log.warning("attribution judge model call failed for %s: %s", domain, exc)
            return {"ai_judge_failed": True, "reason": f"model call failed: {str(exc)[:120]}"}
        kind, arg = _parse_action(raw)

        if kind == "verdict":
            v = _parse_verdict(arg)
            if v:
                return v
            transcript += "\n(your VERDICT was not valid JSON — re-emit it exactly to schema)\n"
            continue

        if kind == "fetch":
            obs = await fetch(arg, forbid)
        elif kind == "search":
            obs = await search(arg)
        else:
            obs = "(no recognized action — reply with a single SEARCH, FETCH, or VERDICT line)"
        transcript += f"\n{kind.upper() or 'NOTE'} {arg}\n<< {obs[:6000]}\n"

    # Steps exhausted — force one final verdict from what was gathered.
    final = f"{system}\n{transcript}\nYou are out of actions. Emit ONLY the VERDICT json now: "
    try:
        raw = await invoke(final)
    except Exception as exc:
        log.warning("attribution judge final model call failed for %s: %s", domain, exc)
        return {"ai_judge_failed": True, "reason": f"model call failed: {str(exc)[:120]}"}
    _, arg = _parse_action(raw)
    return (_parse_verdict(arg) or _parse_verdict(raw)
            or {"ai_judge_failed": True, "reason": "no valid verdict produced"})
