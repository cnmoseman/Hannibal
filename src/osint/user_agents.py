"""User-Agent repository: validation, client-hint derivation, and loading a refreshable
persona list.

Real browsers move fast, so a hard-coded UA list goes stale (and stale/odd UAs are a bot
tell). The current rotation lives in `data/user_agents.json`, refreshed from an upstream
that tracks live browser versions (see scripts/refresh_user_agents.py). This module is the
shared, dependency-free core: it VALIDATES every UA (so a malformed one — e.g. a WebKit UA
missing the `(KHTML, like Gecko)` token — never enters rotation), and DERIVES the coherent
Chromium client hints for each, so the pulled list and the built-in fallback are built the
same way. `http_client.py` consumes this; the refresh script produces the data file.
"""
from __future__ import annotations

import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# The refreshable repository written by the refresh (scripts/refresh_user_agents.py or the
# Settings-tab button). Anchored to the repo so it resolves regardless of CWD.
DATA_PATH = Path(__file__).resolve().parents[2] / "data" / "user_agents.json"

# Upstreams that track live browser versions. jnrbsn/user-agents is regenerated weekly from
# real browser release data; the raw mirror is a fallback.
_SOURCES = [
    "https://jnrbsn.github.io/user-agents/user-agents.json",
    "https://raw.githubusercontent.com/jnrbsn/user-agents/main/user-agents.json",
]

_MOZILLA = re.compile(r"^Mozilla/5\.0 \([^)]+\)\s+\S")


def is_valid_ua(ua: str) -> bool:
    """True if `ua` is a well-formed modern browser User-Agent.

    Catches the common malformations that mark a fake/hand-typed UA: the wrong shape, a
    WebKit UA (Chrome/Safari/Edge) missing the mandatory `(KHTML, like Gecko)` token, or a
    Firefox UA missing its `Gecko/…` build token."""
    if not isinstance(ua, str) or len(ua) < 40 or not _MOZILLA.match(ua):
        return False
    # Reject shell-dangerous characters. UAs are injected into scanner command strings
    # (executor `-H "User-Agent: …"`, nmap `http.useragent='…'`), so a quote/backtick/
    # dollar/backslash could break out of the quoting and execute. Real browser UAs never
    # contain any of these (they use only letters, digits and `.()/;,:_ -`). Audit L2.
    if any(c in ua for c in "\"'`$\\\n\r"):
        return False
    if "AppleWebKit" in ua and "(KHTML, like Gecko)" not in ua:
        return False
    if "Firefox/" in ua and "Gecko/" not in ua:
        return False
    # Must name at least one real engine/browser token.
    if not any(t in ua for t in ("Chrome/", "Firefox/", "Version/", "Edg/")):
        return False
    return True


def _platform(ua: str) -> str:
    if "Windows" in ua:
        return '"Windows"'
    if "Android" in ua:                 # check before the generic Linux match
        return '"Android"'
    if "iPhone" in ua or "iPad" in ua:
        return '"iOS"'
    if "Macintosh" in ua or "Mac OS X" in ua:
        return '"macOS"'
    if "X11" in ua or "Linux" in ua:
        return '"Linux"'
    return '""'


def derive_hints(ua: str) -> dict:
    """The Sec-Ch-Ua* client hints a real browser sends for this UA. Chromium-only —
    Firefox and Safari send none (an empty dict), and sending them there is itself a tell.
    Versions are pulled from the UA so hints and UA can never disagree."""
    mobile = "?1" if "Mobile" in ua else "?0"
    m = re.search(r"Edg/(\d+)", ua)
    if m:
        v = m.group(1)
        return {"Sec-Ch-Ua": f'"Microsoft Edge";v="{v}", "Chromium";v="{v}", "Not.A/Brand";v="24"',
                "Sec-Ch-Ua-Mobile": mobile, "Sec-Ch-Ua-Platform": _platform(ua)}
    m = re.search(r"Chrome/(\d+)", ua)
    if m:                                # real Chrome / Chrome-on-Android (Edge handled above)
        v = m.group(1)
        return {"Sec-Ch-Ua": f'"Not/A)Brand";v="8", "Chromium";v="{v}", "Google Chrome";v="{v}"',
                "Sec-Ch-Ua-Mobile": mobile, "Sec-Ch-Ua-Platform": _platform(ua)}
    return {}                            # Firefox / Safari


def build_personas(uas) -> list[dict]:
    """Turn raw UA strings into {ua, hints} personas, dropping any that fail validation."""
    out: list[dict] = []
    seen: set[str] = set()
    for ua in uas:
        ua = (ua or "").strip()
        if ua in seen or not is_valid_ua(ua):
            continue
        seen.add(ua)
        out.append({"ua": ua, "hints": derive_hints(ua)})
    return out


# ── Realistic rotation builder ──────────────────────────────────────────────────────────────
# A pool that blends in has to look like real traffic, not a flat one-per-OS reference list (the
# raw upstream feed is Linux/Firefox-heavy and carries no mobile). So we keep only the live
# VERSION NUMBERS from upstream — its freshness signal — and stamp them onto a curated template
# set weighted toward what real visitors actually run: mostly Windows/Mac Chrome and mobile
# Safari, a little Firefox and Edge, current phones, a current+one-behind version spread, and
# only a token Linux desktop. The device names are the one hand-maintained bit (the feed has no
# device), so refresh them every year or so; the browser versions stay current on their own.

def _compose_realistic(v: dict) -> list[str]:
    """Build the weighted, real-world UA rotation from a {chrome, edge, firefox, safari, ios}
    version map. Chrome auto-updates fast, so real traffic clusters on the newest major with a
    tail: we spread across the current major and the two before it (weighted toward current),
    which is what analytics actually see. NOTE the ".0.0.0" is not a placeholder — since Chrome's
    UA reduction the build/patch is always frozen to 0.0.0, so every real Chrome N reports exactly
    Chrome/N.0.0.0. Edge always carries the SAME version on its Chromium token and its Edg token
    (a mismatch there is a fingerprint)."""
    c, ff = v["chrome"], v["firefox"]
    c1, c2 = max(1, c - 1), max(1, c - 2)     # one/two majors behind — the update tail
    e = v["edge"]
    ffp = max(1, ff - 1)
    saf, ios = v["safari"], v["ios"]
    return [
        # Windows — the dominant desktop share: Chrome across recent majors, Edge, some Firefox.
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c}.0.0.0 Safari/537.36",
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c1}.0.0.0 Safari/537.36",
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{e}.0.0.0 Safari/537.36 Edg/{e}.0.0.0",
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{ff}.0) Gecko/20100101 Firefox/{ff}.0",
        # macOS — Chrome + Safari + a little Firefox.
        f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c}.0.0.0 Safari/537.36",
        f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf} Safari/605.1.15",
        f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{ffp}.0) Gecko/20100101 Firefox/{ffp}.0",
        # iOS — a large slice of real traffic is iPhone (and some iPad) Safari.
        f"Mozilla/5.0 (iPhone; CPU iPhone OS {ios} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf} Mobile/15E148 Safari/604.1",
        f"Mozilla/5.0 (iPad; CPU OS {ios} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf} Mobile/15E148 Safari/604.1",
        # Android — current flagships on Chrome (Pixel + Samsung Galaxy), across recent majors.
        f"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c}.0.0.0 Mobile Safari/537.36",
        f"Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c1}.0.0.0 Mobile Safari/537.36",
        f"Mozilla/5.0 (Linux; Android 14; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c2}.0.0.0 Mobile Safari/537.36",
        # Linux desktop — a small but real slice.
        f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{c1}.0.0.0 Safari/537.36",
    ]


# Offline baseline: used only when the refreshed data file is missing/invalid (fresh checkout,
# no network). Same realistic template set as a live pull, with reasonably current versions;
# the refresh supersedes them. Every entry passes is_valid_ua() and its hints are derived.
_FALLBACK_VERSIONS = {"chrome": 150, "edge": 150, "firefox": 141, "safari": "18.5", "ios": "18_5"}
BUILTIN_UAS: list[str] = _compose_realistic(_FALLBACK_VERSIONS)


def load_personas() -> list[dict]:
    """The active persona rotation: the refreshed `data/user_agents.json` when present and
    non-empty after validation, else the built-in fallback. Always returns a non-empty list
    of validated personas (never raises)."""
    try:
        if DATA_PATH.exists():
            data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
            raw = data.get("user_agents") if isinstance(data, dict) else data
            personas = build_personas(raw or [])
            if personas:
                return personas
    except Exception:
        pass
    return build_personas(BUILTIN_UAS)


# ── Refresh: pull current-browser-version UAs from upstream ─────────────────────────────────
# Shared by the CLI (scripts/refresh_user_agents.py) and the Settings-tab button, so both
# fetch/validate/synthesise identically. Kept on stdlib urllib (no httpx) to stay free of a
# circular import with http_client (which imports THIS module).

def _fetch(url: str, timeout: int = 20) -> list:
    req = urllib.request.Request(url, headers={"User-Agent": "hannibal-ua-refresh"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (trusted upstreams)
        data = json.loads(r.read().decode("utf-8"))
    return data if isinstance(data, list) else data.get("user_agents", [])


def _extract_versions(raw: list[str]) -> dict:
    """Pull the freshest major of each browser out of the upstream feed. That version signal is
    ALL we take from upstream; the realistic pool shape comes from _compose_realistic."""
    def _mx(pat: str, default: int) -> int:
        vals = [int(m.group(1)) for u in raw if (m := re.search(pat, u))]
        return max(vals) if vals else default

    chrome = _mx(r"Chrome/(\d+)", _FALLBACK_VERSIONS["chrome"])
    edge = _mx(r"Edg/(\d+)", chrome)
    firefox = _mx(r"Firefox/(\d+)", _FALLBACK_VERSIONS["firefox"])
    safs = [m.group(1) for u in raw if (m := re.search(r"Version/(\d+\.\d+) Safari", u))]
    safari = (max(safs, key=lambda s: tuple(int(x) for x in s.split(".")))
              if safs else _FALLBACK_VERSIONS["safari"])
    iphones = [m.group(1) for u in raw if (m := re.search(r"iPhone OS (\d+(?:_\d+)*)", u))]
    ios = (max(iphones, key=lambda s: tuple(int(x) for x in s.split("_")))
           if iphones else safari.replace(".", "_"))
    return {"chrome": chrome, "edge": edge, "firefox": firefox, "safari": safari, "ios": ios}


def fetch_current_uas() -> tuple[list[str], str]:
    """(realistic UA rotation, source url). Pulls the current browser versions from upstream and
    composes a real-world-weighted pool from them (see _compose_realistic), so a refresh stays
    current without ever shipping the upstream's flat, Linux-heavy reference list. Raises if
    every source fails."""
    last: Exception | None = None
    for url in _SOURCES:
        try:
            raw = [u for u in _fetch(url) if is_valid_ua(u)]
            if raw:
                uas = [u for u in _compose_realistic(_extract_versions(raw)) if is_valid_ua(u)]
                return list(dict.fromkeys(uas)), url
        except Exception as exc:  # noqa: BLE001
            last = exc
    raise RuntimeError(f"all UA sources failed (last: {last})")


def write_repository(uas: list[str], source: str) -> dict:
    """Validate + write `data/user_agents.json` and return the persisted payload."""
    personas = build_personas(uas)
    if not personas:
        raise ValueError("no valid user-agents to write")
    payload = {
        "updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
        "count": len(personas),
        "user_agents": [p["ua"] for p in personas],
    }
    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    DATA_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def refresh_repository() -> dict:
    """Pull current UAs and persist them. Returns the payload. Raises on total failure."""
    uas, source = fetch_current_uas()
    return write_repository(uas, source)


def repository_status() -> dict:
    """Current repository state for the UI: whether the refreshed file is in use, its size,
    when it was last updated, its source, and a small sample. Never raises."""
    personas = load_personas()
    meta: dict = {}
    try:
        if DATA_PATH.exists():
            data = json.loads(DATA_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                meta = {"updated": data.get("updated"), "source": data.get("source")}
    except Exception:
        pass
    return {
        "count": len(personas),
        "using_refreshed_file": bool(meta) and DATA_PATH.exists(),
        "updated": meta.get("updated"),
        "source": meta.get("source"),
        "sample": [p["ua"] for p in personas[:4]],
        "agents": [p["ua"] for p in personas],
    }
