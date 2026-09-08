"""Initial-access target ranking (operator-advisory, LLM-driven).

A NEW layer on top of the deterministic attack-surface scorer: it assembles
per-host evidence (gowitness screenshot + metadata + the engagement's recon
aggregate + the deterministic surface score), then asks the LLM — acting as a
red-team operator — how attractive each host is as a FIRST foothold, returning a
tier + rationale + a technique-level initial-access angle per target.

Vision is used when the active model is multimodal (screenshots sent as image
blocks); otherwise it ranks from metadata only and flags `analysis_mode`
'metadata_only' with a visible warning — never a silent downgrade.

Advisory only: it names angles and what to check, never emits raw commands and
never executes anything.
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
from pathlib import Path
from typing import Callable, Optional

import httpx

from src.common.fanout import as_completed_bounded
from src.config import AppConfig, get_config
from src.llm.provider import get_chat_model
from src.osint.active_funnel.tech_detect import httpx_technologies, merge_tech
from src.osint.cve_lookup import _fingerprint_products, lookup_cves
from src.scoring.extract import _host_of, score_surface

log = logging.getLogger(__name__)

# Whether the configured LLM accepts image input. For local/self-hosted models
# (openai_compatible → Ollama) we ASK THE SERVER (/api/show capabilities) instead of
# maintaining a model-name list — so new or renamed vision models just work. Cloud
# providers have no capability API, so these stable family-name hints are the fallback.
_CLOUD_VISION_HINTS = ("gpt-4o", "gpt-4.1", "o1", "o3", "gemini", "grok",
                       "claude-3", "claude-4", "claude-opus", "claude-sonnet", "claude-haiku",
                       "llava", "pixtral", "vision", "-vl")  # generic markers, query-unavailable fallback

_vision_cache: dict[tuple[str, str], bool] = {}

_TIER_ORDER = {"critical": 3, "high": 2, "medium": 1, "low": 0}

# Bounded per-target fan-out for rank_targets (each target = one LLM judgement +
# httpx tech-detect + CVE lookup); 5-8 is the sweet spot — high enough to hide the
# serial LLM latency, low enough to stay a modest outbound load on an authorized target.
_RANK_CONCURRENCY = 6


def _ollama_root(base_url: str) -> Optional[str]:
    """Native Ollama API root from an OpenAI-compatible base_url (…/v1 → …)."""
    b = (base_url or "").strip().rstrip("/")
    if b.endswith("/v1"):
        b = b[:-3].rstrip("/")
    return b or None


def _server_vision_capability(base_url: str, model: str, verify_ssl: bool) -> Optional[bool]:
    """Ask Ollama's /api/show whether `model` advertises the 'vision' capability.

    Returns True/False, or None when the server can't be queried (not Ollama /
    unreachable) so the caller falls back to hints. Cached per (host, model). The
    verify_ssl flag mirrors the chat client so self-signed endpoints work. Never raises.
    """
    root = _ollama_root(base_url)
    if not root or not model:
        return None
    key = (root, model)
    if key in _vision_cache:
        return _vision_cache[key]
    try:
        r = httpx.post(f"{root}/api/show", json={"model": model},
                       timeout=5.0, verify=verify_ssl)
        if r.status_code != 200:
            return None
        caps = [str(c).lower() for c in (r.json().get("capabilities") or [])]
    except Exception:
        return None
    result = "vision" in caps
    _vision_cache[key] = result
    return result


def supports_vision(cfg: Optional[AppConfig] = None) -> bool:
    """True when the configured LLM can accept image input.

    For openai_compatible (Ollama) the server is asked for the model's real
    capabilities; on any failure it falls back to the cloud/name hints.
    """
    if cfg is None:
        cfg = get_config()
    provider = (cfg.llm.provider or "").lower()
    if provider == "anthropic":
        return True
    if provider == "claude_code":
        return False   # the CLI path stringifies message content — no images
    if provider == "openai_compatible":
        asked = _server_vision_capability(getattr(cfg.llm, "base_url", None) or "",
                                          cfg.llm.model or "",
                                          getattr(cfg.llm, "verify_ssl", True))
        if asked is not None:
            return asked
    model = (cfg.llm.model or "").lower()
    return any(h in model for h in _CLOUD_VISION_HINTS)


def build_targets(aggregate: dict, web_intel: dict, apex: str) -> list[dict]:
    """Assemble per-host evidence from the recon aggregate + gowitness web intel.

    Every resolving host (a subdomain/apex with an IP) becomes a target. Web hosts
    carry their gowitness screenshot + HTTP metadata; all hosts carry open ports,
    high/critical nuclei hits, and their deterministic attack-surface score/band.
    Pure — no I/O."""
    apex = (apex or "").lower().strip()

    # Deterministic surface score per host (one input to the LLM's judgement).
    surface = score_surface(aggregate, apex)
    surf_by_host = {a["host"]: a for a in surface.get("assets", [])}

    # Ports per host.
    ports_by_host: dict[str, list[int]] = {}
    for p in aggregate.get("ports", []) or []:
        try:
            port = int(p.get("port"))
        except (TypeError, ValueError):
            continue
        host = str(p.get("target") or apex).lower().strip()
        if host:
            ports_by_host.setdefault(host, [])
            if port not in ports_by_host[host]:
                ports_by_host[host].append(port)

    # High/critical nuclei hits per host.
    nuclei_by_host: dict[str, list[str]] = {}
    for n in aggregate.get("nuclei", []) or []:
        sev = str(n.get("severity") or "").lower()
        if sev not in ("high", "critical"):
            continue
        host = _host_of(str(n.get("matched_at") or "")) or apex
        name = str(n.get("template") or n.get("name") or n.get("template_id") or "finding")
        nuclei_by_host.setdefault(host, []).append(f"{sev}:{name}")

    targets: dict[str, dict] = {}

    def _ensure(host: str) -> dict:
        host = (host or "").lower().strip()
        t = targets.get(host)
        if t is None:
            surf = surf_by_host.get(host, {})
            t = targets[host] = {
                "host": host, "is_web": False, "url": "", "screenshot_file": "",
                "status": None, "title": "", "server": "", "technologies": [],
                "ports": ports_by_host.get(host, []),
                "nuclei": nuclei_by_host.get(host, []),
                "surface_score": surf.get("score", 0),
                "surface_band": surf.get("band", "low"),
                "surface_breakdown": [b.get("desc", "") for b in (surf.get("breakdown") or [])][:8],
            }
        return t

    # Web hosts from gowitness intel.
    for rec in web_intel.get("results", []) or []:
        host = _host_of(str(rec.get("url") or rec.get("final_url") or ""))
        if not host:
            continue
        t = _ensure(host)
        t["is_web"] = True
        t["url"] = rec.get("url") or t["url"]
        t["screenshot_file"] = rec.get("file") or ""
        t["status"] = rec.get("status")
        t["title"] = rec.get("title") or ""
        t["server"] = rec.get("server") or ""
        techs = rec.get("technologies") or []
        if techs:
            t["technologies"] = techs

    # All resolving subdomains (with an IP), so non-web hosts (open RDP/SSH/db/etc.)
    # still get ranked on their service exposure.
    for host, e in (aggregate.get("subs") or {}).items():
        if e.get("ips"):
            _ensure(host)

    return list(targets.values())


# The triage rubric lives in an editable Markdown file so the judging criteria can be tuned
# without a code change and audited in one place; the constant below is the fallback used
# when the file is missing. A structured rubric (explicit tiers + worked examples) is what
# actually holds different models to the same verdicts — see config/initial_access_rubric.md.
_RUBRIC_PATH = Path(__file__).resolve().parents[2] / "config" / "initial_access_rubric.md"


def _load_system_prompt() -> str:
    try:
        text = _RUBRIC_PATH.read_text(encoding="utf-8").strip()
        return text or _SYSTEM_PROMPT_DEFAULT
    except OSError:
        return _SYSTEM_PROMPT_DEFAULT


_SYSTEM_PROMPT_DEFAULT = (
    "You are a senior red-team operator triaging an AUTHORIZED engagement's external "
    "attack surface. For the single host described, judge how attractive it is as a "
    "FIRST foothold for INITIAL ACCESS — weigh login/identity portals (VPN/webmail/OWA/"
    "Citrix/RDWeb/SSO), admin & management interfaces, exposed management/DB ports, "
    "known-vulnerable or end-of-life software/versions, exposed dev/staging, upload/file "
    "surfaces, and default or misconfigured apps. A clean marketing page is low value; a "
    "login portal or an outdated admin panel is high value. Be evidence-grounded: cite "
    "what you actually see. If a 'Version-matched CVEs' line is present, those CVE IDs are "
    "REAL (looked up from NVD/Exploit-DB for the detected product+version) — weigh them "
    "heavily, especially KEV/exploited or high-CVSS ones, and you may cite them by ID. You "
    "may also reason about related CVEs that COULD apply to that product/version family, but "
    "clearly mark those as unverified (e.g. 'likely' / 'check'); NEVER invent a CVE ID that "
    "isn't in the provided list and isn't clearly hedged. The 'angle' is a technique or "
    "what-to-check, NOT a command "
    "(e.g. 'OWA login -> password-spray candidate', 'Confluence 7.13 -> CVE-2022-26134 OGNL RCE'). "
    'Respond with ONLY one JSON object, no prose or fences: '
    '{"priority": <0-100>, "tier": "critical|high|medium|low", '
    '"reason": "<=25 words, grounded in the evidence", "angle": "<=20 words, technique/what-to-check"}'
)


async def _enrich_cves(target: dict, *, source: str = "nvd") -> list[dict]:
    """Look up REAL CVEs for the target's fingerprinted products (from the gowitness
    Server header + technologies). Flat, de-duped, KEV-then-CVSS first. Never raises;
    empty when no versioned product can be matched (so no network call is made)."""
    server = str(target.get("server") or "")
    techs = " ".join(str(t) for t in (target.get("technologies") or []))
    products = _fingerprint_products(server, techs)
    if not products:
        return []
    flat: list[dict] = []
    seen: set[str] = set()
    for name, ver in products[:3]:
        res = await lookup_cves(name, ver, source=source)
        for c in res.get("cves") or []:
            cid = c.get("cve_id")
            if cid and cid in seen:
                continue
            if cid:
                seen.add(cid)
            flat.append({**c, "product": f"{name} {ver}"})
    flat.sort(key=lambda c: (0 if c.get("kev") else 1, -(c.get("cvss") or 0)))
    return flat[:12]


def _cve_evidence_line(cves: list[dict]) -> str:
    """One compact evidence line listing the looked-up CVEs (real, version-matched)."""
    bits = []
    for c in cves[:10]:
        tags = []
        if c.get("cvss") is not None:
            tags.append(f"CVSS {c['cvss']}")
        if c.get("kev"):
            tags.append("KEV/exploited")
        if c.get("epss"):
            tags.append(f"EPSS {c['epss']}")
        meta = f" ({', '.join(tags)})" if tags else ""
        bits.append(f"{c.get('cve_id') or c.get('summary','')}{meta} for {c.get('product','')}")
    return "Version-matched CVEs (real lookup): " + "; ".join(bits)


def _evidence_text(t: dict) -> str:
    parts = [f"Host: {t['host']}"]
    if t.get("is_web"):
        parts.append(f"URL: {t.get('url','')}")
        if t.get("status") is not None:
            parts.append(f"HTTP status: {t['status']}")
        if t.get("title"):
            parts.append(f"Page title: {t['title']}")
        if t.get("server"):
            parts.append(f"Server: {t['server']}")
        if t.get("technologies"):
            parts.append(f"Technologies: {', '.join(map(str, t['technologies']))}")
    else:
        parts.append("No web service (not screenshotted).")
    if t.get("ports"):
        parts.append(f"Open ports: {', '.join(str(p) for p in t['ports'])}")
    if t.get("nuclei"):
        parts.append(f"Nuclei (high/critical): {', '.join(t['nuclei'][:8])}")
    if t.get("cves"):
        parts.append(_cve_evidence_line(t["cves"]))
    parts.append(f"Attack-surface score: {t.get('surface_score',0)} ({t.get('surface_band','low')})")
    if t.get("surface_breakdown"):
        parts.append(f"Surface signals: {', '.join(t['surface_breakdown'])}")
    return "\n".join(parts)


def _load_image_block(screenshot_dir: Optional[Path], fname: str) -> Optional[dict]:
    """Base64 a screenshot PNG into a LangChain image_url content block, or None."""
    if not screenshot_dir or not fname:
        return None
    p = (Path(screenshot_dir) / fname)
    try:
        from src.safeguards import artifact_store
        raw = artifact_store.read_bytes(p)   # decrypts an at-rest-encrypted shot; plaintext passes through
        if raw is None:
            return None
        b64 = base64.b64encode(raw).decode("ascii")
    except Exception:   # OSError, or SecretsError when the vault is locked
        return None
    mime = "image/jpeg" if p.suffix.lower() in (".jpg", ".jpeg") else "image/png"
    return {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}}


def _parse_assessment(content: str) -> dict:
    """Extract the JSON object from an LLM response, tolerating fences/prose."""
    content = (content or "").strip()
    start, end = content.find("{"), content.rfind("}")
    if start == -1 or end == -1 or end < start:
        return {}
    try:
        obj = json.loads(content[start:end + 1])
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def _normalize(assessment: dict, target: dict) -> dict:
    """Coerce an LLM assessment into a clean ranked entry, falling back to the
    deterministic surface band when the model gives nothing usable."""
    tier = str(assessment.get("tier", "")).lower().strip()
    if tier not in _TIER_ORDER:
        tier = target.get("surface_band", "low")
    try:
        priority = int(assessment.get("priority"))
        priority = max(0, min(100, priority))
    except (TypeError, ValueError):
        priority = int(target.get("surface_score", 0))
    return {
        "host": target["host"],
        "url": target.get("url", ""),
        "is_web": target.get("is_web", False),
        "screenshot_file": target.get("screenshot_file", ""),
        "tier": tier,
        "priority": priority,
        "reason": str(assessment.get("reason", ""))[:200],
        "angle": str(assessment.get("angle", ""))[:200],
        "ports": target.get("ports", []),
        "surface_score": target.get("surface_score", 0),
        "cves": target.get("cves", []),
    }


async def _assess(target: dict, model, *, with_vision: bool,
                  screenshot_dir: Optional[Path],
                  system_prompt: Optional[str] = None) -> dict:
    """One per-target LLM judgement. Fail-safe: on error, fall back to the
    deterministic surface score so the target is still ranked."""
    from langchain_core.messages import HumanMessage, SystemMessage

    prompt = system_prompt or _load_system_prompt()
    content: list | str = _evidence_text(target)
    if with_vision and target.get("is_web") and target.get("screenshot_file"):
        block = _load_image_block(screenshot_dir, target["screenshot_file"])
        if block:
            content = [{"type": "text", "text": _evidence_text(target)}, block]

    try:
        resp = await asyncio.get_event_loop().run_in_executor(
            None, lambda: model.invoke([SystemMessage(content=prompt),
                                        HumanMessage(content=content)])
        )
        return _normalize(_parse_assessment(resp.content), target)
    except Exception as exc:
        log.warning("initial-access assess failed for %s (%s) — using surface score",
                    target.get("host"), exc)
        return _normalize({}, target)


async def rank_targets(aggregate: dict, web_intel: dict, apex: str, *,
                       cfg: Optional[AppConfig] = None, model=None,
                       screenshot_dir: Optional[Path] = None, cap: int = 50,
                       cve_source: str = "nvd",
                       on_progress: Optional[Callable[[int, int, dict], None]] = None,
                       concurrency: int = _RANK_CONCURRENCY) -> dict:
    """Rank resolving hosts by initial-access priority (per-target LLM judgement,
    then a deterministic order by tier+priority — a few ugly hosts should top it).

    Returns {analysis_mode, warning, targets:[ranked...], count}. `on_progress(done,
    total, entry)` is called after each target so callers can stream progress."""
    if cfg is None:
        cfg = get_config()
    targets = build_targets(aggregate, web_intel, apex)
    # Cap: worst deterministic surface first, so a huge scope keeps the interesting ones.
    targets.sort(key=lambda t: -int(t.get("surface_score", 0)))
    targets = targets[:max(1, cap)]

    vision = supports_vision(cfg)
    warning = None
    if not vision:
        warning = ("Ranked from metadata only — the active model does not accept images. "
                   "Switch to a vision-capable provider (Anthropic API) to include "
                   "screenshot analysis.")

    if model is None:
        model = get_chat_model(cfg)

    system_prompt = _load_system_prompt()          # load the rubric once per ranking run
    total = len(targets)
    limit = max(1, min(concurrency, total))
    ranked_by_idx: list[Optional[dict]] = [None] * total

    async def _rank_one(idx: int, t: dict) -> tuple[int, dict]:
        """Full per-target chain (tech-detect -> CVE enrich -> LLM judge), isolated so
        one bad host never drops the batch. Mirrors the serial body exactly otherwise:
        - Deep tech-detect: httpx's fingerprint DB adds backend/version detail the
          gowitness browser sniff misses ("PHP:8.1", "Apache 2.4.52"), which is exactly
          what the CVE matcher needs. Enrich BEFORE the lookup + LLM so both see it.
          Best-effort — no-op if httpx is absent or the host is unreachable.
        - Real CVE lookup for the host's fingerprinted product/version (no-op when
          there's no versioned product) — becomes evidence for the LLM's judgement.
        On any unexpected failure, fall back to the deterministic surface score."""
        try:
            if t.get("is_web") and t.get("url"):
                extra = await httpx_technologies(t["url"])
                if extra:
                    t["technologies"] = merge_tech(t.get("technologies"), extra)
            t["cves"] = await _enrich_cves(t, source=cve_source)
            entry = await _assess(t, model, with_vision=vision,
                                  screenshot_dir=screenshot_dir, system_prompt=system_prompt)
        except Exception as exc:  # belt-and-suspenders: _assess/_enrich already never raise
            log.warning("initial-access rank failed for %s (%s) — using surface score",
                        t.get("host"), exc)
            entry = _normalize({}, t)
        return idx, entry

    done = 0
    async for idx, entry in as_completed_bounded(
            (_rank_one(i, t) for i, t in enumerate(targets)), limit=limit):
        ranked_by_idx[idx] = entry
        done += 1
        if on_progress:
            try:
                on_progress(done, total, entry)
            except Exception:
                pass

    ranked: list[dict] = [e for e in ranked_by_idx if e is not None]

    # Final ranking pass: tier, then priority, then surface score, worst-first.
    ranked.sort(key=lambda e: (_TIER_ORDER.get(e["tier"], 0), e["priority"],
                               e.get("surface_score", 0)), reverse=True)

    return {"analysis_mode": "vision" if vision else "metadata_only",
            "warning": warning, "targets": ranked, "count": len(ranked)}
