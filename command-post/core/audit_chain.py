"""Hash-chained audit log (off-box).

Each entry commits to the previous entry's hash, so any PARTIAL tamper — an edited
field, a reorder, or a splice/drop — breaks the chain and ``verify_chain`` returns
False. We store only the payload's hash, not the payload — enough to detect that a
recorded entry was altered, without keeping the (possibly sensitive) payload.

SCOPE (P0): the chain is keyless and self-anchored, so it detects tampering but
does NOT resist a wholesale rewrite — an attacker with write access to the whole
audit store can recompute a fresh consistent chain and pass verify_chain. Two
mitigations make it hold: keep the log OFF-BOX (append-only sink the operators
can't rewrite — S3 Object Lock in the AWS design) and, in P4, sign each tip so a
trusted external head anchors the chain. Until then, "off-box" is the real
guarantee; verify_chain only catches in-place edits of a log you already trust.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


GENESIS_PREV = "0" * 64


@dataclass
class AuditEntry:
    seq: int
    ts: str
    operator_id: str
    action: str
    payload_hash: str
    prev_hash: str
    entry_hash: str


def _payload_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _entry_hash(prev_hash: str, seq: int, ts: str, operator_id: str,
                action: str, payload_hash: str) -> str:
    material = f"{prev_hash}|{seq}|{ts}|{operator_id}|{action}|{payload_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append(chain: list[AuditEntry], ts: str, operator_id: str,
           action: str, payload: dict) -> AuditEntry:
    """Append a new hash-linked entry and return it.

    ``seq`` is the entry's index; ``prev_hash`` is the last entry's ``entry_hash``
    (or GENESIS for the first). ``entry_hash`` commits to all of those fields.
    """
    seq = len(chain)
    prev_hash = chain[-1].entry_hash if chain else GENESIS_PREV
    ph = _payload_hash(payload)
    entry = AuditEntry(
        seq=seq,
        ts=ts,
        operator_id=operator_id,
        action=action,
        payload_hash=ph,
        prev_hash=prev_hash,
        entry_hash=_entry_hash(prev_hash, seq, ts, operator_id, action, ph),
    )
    chain.append(entry)
    return entry


def verify_chain(chain: list[AuditEntry]) -> bool:
    """Recompute every hash and linkage. Any tamper => False.

    Catches: an edited field (recomputed entry_hash won't match the stored one),
    a reordered/spliced entry (seq or prev_hash linkage breaks), and a dropped
    entry (seq gap).
    """
    prev = GENESIS_PREV
    for i, e in enumerate(chain):
        if e.seq != i:
            return False
        if e.prev_hash != prev:
            return False
        expected = _entry_hash(e.prev_hash, e.seq, e.ts, e.operator_id,
                               e.action, e.payload_hash)
        if expected != e.entry_hash:
            return False
        prev = e.entry_hash
    return True
