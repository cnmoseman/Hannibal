"""Command Post wire format — the idempotency key.

Ported (byte-for-byte on the hashing) from the standalone prototype's
core/idempotency.py so this in-app CLIENT produces the exact Idempotency-Key the
Command Post keys its replay ledger on. The CP does NOT compare the client's header
against a recompute — it USES the header when present (command_post/app.py) — so the
client must always send it and it must be correct. If the header were ever omitted,
the CP's own fallback recompute uses different field defaults (severity "unknown",
last_seen clamped), so the keys would diverge and replay accounting would break;
`PushClient.push` therefore always sends the header computed here.

Finding fingerprints themselves are NOT computed here: real Hannibal findings already
carry the app's fingerprint, and the rare NULL-fp row is synthesized in sync.py with
the app's own findings_store._fp (so all operators' clients agree).
"""
from __future__ import annotations

import hashlib
import json


def idempotency_key(operator_id: str, engagement_id: str, findings) -> str:
    """Deterministic sha256 over operator + engagement + each finding's CONTENT.

    `findings` are wire dicts ({fingerprint, source, severity, title, asset,
    last_seen, data, ...}). Sorting the per-finding tuples keeps the key
    order-invariant (a shuffled but identical batch → same key = a recognized
    retry); including the mutable fields (not just the fingerprint) means a genuine
    re-scan update gets a NEW key and flows through the CP's merge instead of being
    swallowed as a replay. Field order + compact separators MUST match the CP.
    """
    items = sorted(
        (
            f.get("fingerprint", ""),
            f.get("source", ""),
            f.get("severity", ""),
            f.get("title", ""),
            f.get("asset", ""),
            f.get("last_seen", ""),
            # Retraction fields — a withdrawal (and a later re-activation, distinguished by
            # the monotonic status_updated_at) gets a NEW key so it flows through the CP
            # merge instead of being swallowed as a replay. MUST match the CP fallback
            # (command_post/core/idempotency.py): same position, same types (bool + str).
            bool(f.get("withdrawn", False)),
            str(f.get("status_updated_at", "")),
            json.dumps(f.get("data", {}), sort_keys=True, separators=(",", ":")),
        )
        for f in findings
    )
    canonical = json.dumps(
        {"operator": operator_id, "engagement": engagement_id, "items": items},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
