"""Per-operator audit-log chain (the /v1/audit ingest side).

The Hannibal Client pushes its LOCAL audit_log (every command an operator ran, with
the semantic event_type: proposed / approved / rejected / executed / blocked) up to
the Command Post. Unlike /v1/activity — which sends a lossy 6-column command feed for
the tempo chart — this keeps the full record and makes it tamper-evident.

Each engagement+operator gets its OWN hash chain, built with the same
``core.audit_chain`` primitives the CP already uses for its management log. The chain
commits to the semantic fields, so an edit to a stored command (or a reorder, splice,
or drop) after ingest breaks ``verify_operator_chain`` — the lead sees the operator's
badge flip from verified to tampered.

SCOPE: like ``core.audit_chain``, the chain is keyless and self-anchored, so it detects
in-place edits of a store you already trust; "off-box / append-only" is the real
guarantee against a wholesale rewrite. It does NOT prove the operator's LOCAL Hannibal
log was untampered before it was pushed — the client does not sign entries at write
time (that would be an end-to-end change to the Hannibal app). This chain covers the
Command Post side: what was received is what the lead reviews, unaltered.
"""

from __future__ import annotations

from core import audit_chain
from core.audit_chain import AuditEntry, verify_chain
from core.fingerprint import compute_fingerprint

# The semantic fields the chain commits to. An edit to any of these after ingest
# changes the recomputed payload hash and trips verification. Kept in one place so
# ingest (chaining) and verify (recompute) can never drift apart.
_PAYLOAD_FIELDS = (
    "ts", "event_type", "agent_name", "command", "target",
    "output", "source_ip", "exit_code",
)


def opt_int(v: object) -> int | None:
    """Coerce a wire exit_code to Optional[int]. MemoryStore would accept any JSON scalar,
    but the PgStore INTEGER column rejects a str/float — so an uncoerced "0"/0.5 succeeds on
    one store and 500s on the other. Normalizing here keeps the two stores in agreement AND
    stabilizes the hashed payload so the HC-side tip recompute matches the CP byte-for-byte.
    bool is treated as absent (an exit_code is never a boolean)."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def normalize_row(entry: dict) -> dict:
    """The canonical audit row from a wire entry: EXACTLY the fields the chain commits to,
    normalized identically wherever a tip is computed. Both the CP ingest handler and the
    HC-side Phase-2 signer build their rows through here, so a locally-computed tip and the
    server-computed tip agree bit-for-bit (any drift would sign a tip the CP never holds)."""
    return {
        "ts": entry.get("ts") or "",
        "event_type": str(entry.get("event_type") or ""),
        "agent_name": entry.get("agent_name") or "",
        "command": entry.get("command") or "",
        "target": entry.get("target") or "",
        "output": entry.get("output") or "",
        "source_ip": entry.get("source_ip") or "",
        "exit_code": opt_int(entry.get("exit_code")),
    }


def compute_tip(engagement_id: str, operator_id: str,
                entries: list[dict]) -> AuditEntry | None:
    """Replay a batch of RAW wire entries through the SAME order+dedup the CP ingest uses
    and return the resulting chain tip (highest-seq AuditEntry), or None when the batch adds
    nothing. The HC signer calls this to learn the tip it must sign; because the client
    pushes its FULL ordered log every time and the CP dedups by entry_fingerprint, this tip
    equals the CP's tip after ingest. Starts from an EMPTY chain (seq 0): valid only when the
    full log is pushed — a delta/cursor push would diverge from the CP's continued seq."""
    chain: list[AuditEntry] = []
    seen: set[str] = set()
    tip: AuditEntry | None = None
    for e in entries:
        if not isinstance(e, dict):
            continue
        row = normalize_row(e)
        fp = entry_fingerprint(engagement_id, row)
        if fp in seen:
            continue
        seen.add(fp)
        tip = append_entry(chain, operator_id, row)
    return tip


def audit_payload(row: dict) -> dict:
    """The hashed view of one audit row: the operator-supplied semantic content,
    normalized so a missing text field is '' (never None) and only exit_code stays
    nullable. Both ingest and verify hash EXACTLY this dict."""
    out = {f: (row.get(f) or "") for f in _PAYLOAD_FIELDS if f != "exit_code"}
    out["exit_code"] = row.get("exit_code")
    return out


def entry_fingerprint(engagement_id: str, row: dict) -> str:
    """Dedup identity for one audit row. Includes event_type so the SAME command at
    the SAME instant recorded as 'proposed' and later 'executed' stays two distinct
    entries (they are two real events), while a replay of an identical row collapses.
    Deliberately excludes ``output`` (large / volatile) so a retry stays idempotent."""
    return compute_fingerprint(
        engagement_id, "audit",
        row.get("ts") or "",
        str(row.get("event_type") or ""),
        row.get("agent_name") or "",
        row.get("command") or "",
        row.get("target") or "",
    )


def append_entry(chain: list[AuditEntry], operator_id: str, row: dict) -> AuditEntry:
    """Chain one audit row onto the operator's existing chain and return the new
    AuditEntry. The action field carries event_type; the payload is ``audit_payload``.
    Mutates ``chain`` in place (like ``core.audit_chain.append``)."""
    ts = row.get("ts") or ""
    return audit_chain.append(chain, ts, operator_id,
                              str(row.get("event_type") or ""), audit_payload(row))


def rows_to_chain(rows: list[dict]) -> list[AuditEntry]:
    """Reconstruct the AuditEntry chain from stored rows, seq-ordered — the input to
    ``verify_chain`` and the tip a fresh ingest appends onto."""
    entries: list[AuditEntry] = []
    for r in sorted(rows, key=lambda x: x["seq"]):
        entries.append(AuditEntry(
            seq=int(r["seq"]), ts=r.get("ts") or "",
            operator_id=r.get("operator_id") or "",
            action=str(r.get("event_type") or ""),
            payload_hash=r["payload_hash"], prev_hash=r["prev_hash"],
            entry_hash=r["entry_hash"]))
    return entries


def verify_operator_chain(rows: list[dict]) -> bool | None:
    """Recompute one operator's chain from the stored rows. None if the operator has
    no entries. False if any stored payload_hash disagrees with the current semantic
    fields (a field was edited after ingest) OR the hash linkage/seq is broken. True
    when every entry recomputes and links cleanly."""
    if not rows:
        return None
    for r in rows:
        if audit_chain._payload_hash(audit_payload(r)) != r.get("payload_hash"):
            return False  # a semantic field was altered after ingest
    return verify_chain(rows_to_chain(rows))
