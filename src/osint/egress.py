"""Distributed egress for ACTIVE target recon.

The funnel fans out across many hosts from ONE source IP, and the single biggest scan tell
is a defender correlating "one IP touched N of my hosts." Per-request stealth (UA rotation,
JA3 impersonation, pacing) does nothing about that. This module spreads target-facing
requests across an operator-supplied pool of proxies (`osint.egress.proxies`) so no single
IP shows the whole-cohort fan-out.

Two selection primitives:
  - `for_host(host)` — a STABLE proxy per host (consistent hash), so a given target always
    sees the same source IP (looks like one ordinary client) while different hosts spread.
    Used on per-host request paths (the fingerprint GET, the WAF probe, per-host nuclei/ffuf).
  - `next_proxy()` — round-robin, one per invocation, for BATCHED tools (the whole-cohort
    httpx probe, gowitness) that can only bind a single proxy per run.

Inert by design: an empty pool makes both return None, so every caller behaves exactly as it
did before. Scope is active target recon only — passive keyed-API calls (Shodan/Censys/NVD)
never pass through here, so their auth is untouched.

The pool is only the rotation mechanism; the operator supplies the IPs (FireProx / VPS spread
recommended; residential gateways with sticky sessions are a later addition).
"""
from __future__ import annotations

import hashlib
import itertools
import threading
from typing import Optional


def _pool() -> list[str]:
    """The configured proxy URLs (trimmed, non-empty), or [] when unset/unavailable."""
    try:
        from src.config import get_config
        return [p.strip() for p in (get_config().osint.egress.proxies or []) if p and p.strip()]
    except Exception:
        return []


def configured() -> bool:
    """Whether a distributed-egress pool is set. When False, callers leave direct."""
    return bool(_pool())


def for_host(host: str) -> Optional[str]:
    """Stable proxy URL for `host` (consistent hash into the pool), or None if no pool is
    configured. Deterministic within and across runs, so a target never sees its source IP
    hop mid-engagement."""
    pool = _pool()
    if not pool:
        return None
    digest = hashlib.sha256((host or "").strip().lower().encode()).hexdigest()
    return pool[int(digest, 16) % len(pool)]


_rr_lock = threading.Lock()
_rr_counter = itertools.count()


def next_proxy() -> Optional[str]:
    """Round-robin proxy URL for a batched-tool invocation, or None if no pool is configured.
    Batched tools bind one proxy for the whole batch, so this only spreads ACROSS invocations
    (a single batch still shares one IP — full per-host distribution needs host sharding)."""
    pool = _pool()
    if not pool:
        return None
    with _rr_lock:
        i = next(_rr_counter)
    return pool[i % len(pool)]
