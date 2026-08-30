"""Idempotent push batches.

A retried push — a byte-identical batch resent (network retry) — must be a no-op
on the server: the first attempt records a result under a deterministic key;
replays return that stored result without re-applying the merge. The key is
stable under batch REORDERING but sensitive to CONTENT: a later re-scan that
updates the same fingerprints (new severity / last_seen / data) produces a
different key, so it flows through merge (freshest-wins) instead of being
silently swallowed as a replay.
"""

from __future__ import annotations

import hashlib
import json
from typing import Iterable


def idempotency_key(operator_id: str, engagement_id: str,
                    findings: Iterable[Finding]) -> str:  # noqa: F821 (fwd ref)
    """Deterministic sha256 over operator + engagement + each finding's CONTENT.

    Sorting the per-finding items keeps the key order-invariant (a shuffled but
    otherwise identical batch → same key = a recognized retry). Including the
    mutable fields (severity/title/asset/last_seen/data), not just the
    fingerprint, means a genuine update to the same finding gets a NEW key and is
    NOT mistaken for a replay — so merge's freshest-wins stays reachable.
    """
    items = sorted(
        (
            f.fingerprint, f.source, f.severity, f.title, f.asset, f.last_seen,
            # Retraction fields — a withdrawal (and a later re-activation, distinguished by the
            # monotonic status_updated_at) gets a NEW key so it is not swallowed as a replay.
            # MUST match the HC authoritative key (src/team_server/wire.py): same position, same
            # types (bool + str). The header key wins in prod; this keeps the fallback in lockstep.
            bool(f.withdrawn), f.status_updated_at,
            json.dumps(f.data, sort_keys=True, separators=(",", ":")),
        )
        for f in findings
    )
    canonical = json.dumps(
        {"operator": operator_id, "engagement": engagement_id, "items": items},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class IdempotencyLedger:
    """In-memory replay ledger (Postgres ``idempotency`` table in prod)."""

    def __init__(self) -> None:
        self._store: dict[str, dict] = {}

    def seen(self, key: str) -> bool:
        return key in self._store

    def record(self, key: str, result: dict) -> None:
        # First writer wins: a genuine replay must not overwrite the stored
        # result, so record is a no-op once the key exists.
        self._store.setdefault(key, result)

    def result_for(self, key: str) -> dict | None:
        return self._store.get(key)
