"""HC-side batch-tip signing for the /v1/audit push (Phase 2 signer).

The Hannibal Client signs the tip of the per-operator audit chain with its mTLS PRIVATE
KEY so the Command Post can prove ORIGIN: a root-CP attacker who recomputes a fresh
keyless chain cannot forge a valid tip signature. The CP verifies the signature against
the presenting, already-trust-checked leaf public key (see command-post/core/audit_sig).

WHY THIS IS A DUPLICATE. The signed tip must be byte-for-byte what the CP recomputes, so
the canonical message + the chain machinery (normalize -> fingerprint dedup -> payload
hash -> entry hash) here mirror ``command-post/core`` (audit_sig, operator_audit,
audit_chain, fingerprint) EXACTLY. The HC (``src``) and the Command Post (``command-post``)
are separate deployables with disjoint import roots — ``src`` cannot import that ``core``
package at runtime — so the minimal logic is reproduced here and pinned by an equivalence
test (tests/test_team_server_audit_sign.py) that imports both and asserts identical bytes.
If either side's canonical shape ever changes, that test fails until both move together.

BEST-EFFORT: signing is auxiliary to the push. ``build_tip_sig`` returns None on ANY
problem (no key, unreadable key, unsupported key type, empty batch), so the caller pushes
UNSIGNED rather than failing the sync.

PURE-STDLIB canonical/chain layer; ``cryptography`` is imported lazily inside the signer.
"""
from __future__ import annotations

import base64
import hashlib
import json

# ── canonical message (mirror of core.audit_sig) ────────────────────────────
# Domain-separation tag + version. Bump the suffix IN LOCKSTEP with core.audit_sig if the
# canonical message ever changes, so an old signature can never verify under new rules.
TIP_DOMAIN_TAG = b"hannibal-audit-tip-v1"

ALG_ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
ALG_RSA_PKCS1_SHA256 = "rsa-pkcs1-sha256"

_GENESIS_PREV = "0" * 64

# The semantic fields the chain commits to (mirror of core.operator_audit._PAYLOAD_FIELDS).
_PAYLOAD_FIELDS = (
    "ts", "event_type", "agent_name", "command", "target",
    "output", "source_ip", "exit_code",
)


def canonical_tip_message(engagement_id: str, operator_id: str, seq: int,
                          entry_hash: str) -> bytes:
    """The exact bytes the HC signs and the CP verifies for one batch tip. Domain-tag +
    canonical JSON (sorted keys, tight separators) over identity + content — byte-identical
    to ``core.audit_sig.canonical_tip_message``."""
    body = json.dumps(
        {
            "engagement_id": engagement_id,
            "operator_id": operator_id,
            "seq": int(seq),
            "entry_hash": entry_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return TIP_DOMAIN_TAG + b"|" + body.encode("utf-8")


# ── chain layer (mirror of core.operator_audit + audit_chain + fingerprint) ──
def _opt_int(v: object) -> int | None:
    """Coerce a wire exit_code to Optional[int]; bool is treated as absent. Mirrors
    ``core.operator_audit.opt_int`` so the hashed payload matches the CP byte-for-byte."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _normalize_row(entry: dict) -> dict:
    """Canonical audit row (mirror of ``core.operator_audit.normalize_row``)."""
    return {
        "ts": entry.get("ts") or "",
        "event_type": str(entry.get("event_type") or ""),
        "agent_name": entry.get("agent_name") or "",
        "command": entry.get("command") or "",
        "target": entry.get("target") or "",
        "output": entry.get("output") or "",
        "source_ip": entry.get("source_ip") or "",
        "exit_code": _opt_int(entry.get("exit_code")),
    }


def _audit_payload(row: dict) -> dict:
    """The hashed view of one row (mirror of ``core.operator_audit.audit_payload``)."""
    out = {f: (row.get(f) or "") for f in _PAYLOAD_FIELDS if f != "exit_code"}
    out["exit_code"] = row.get("exit_code")
    return out


def _compute_fingerprint(engagement_id: str, source: str, *parts: str) -> str:
    """Field-separated sha256 identity (mirror of ``core.fingerprint.compute_fingerprint``)."""
    sep = "\x1f"
    raw = sep.join([engagement_id, source, *[str(p) for p in parts]])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _entry_fingerprint(engagement_id: str, row: dict) -> str:
    """Dedup identity for one row (mirror of ``core.operator_audit.entry_fingerprint``)."""
    return _compute_fingerprint(
        engagement_id, "audit",
        row.get("ts") or "",
        str(row.get("event_type") or ""),
        row.get("agent_name") or "",
        row.get("command") or "",
        row.get("target") or "",
    )


def _payload_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _entry_hash(prev_hash: str, seq: int, ts: str, operator_id: str,
                action: str, payload_hash: str) -> str:
    material = f"{prev_hash}|{seq}|{ts}|{operator_id}|{action}|{payload_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def compute_tip(engagement_id: str, operator_id: str,
                entries: list[dict]) -> tuple[int, str] | None:
    """Replay a batch of RAW wire entries through the SAME order + dedup the CP ingest uses
    and return the chain tip as ``(seq, entry_hash)``, or None when the batch adds nothing.
    Starts from an EMPTY chain (seq 0): valid only when the FULL ordered log is pushed — a
    delta push would sign a tip the CP's continued chain never holds. Mirror of
    ``core.operator_audit.compute_tip``."""
    seen: set[str] = set()
    prev_hash = _GENESIS_PREV
    seq = -1
    tip: tuple[int, str] | None = None
    for e in entries:
        if not isinstance(e, dict):
            continue
        row = _normalize_row(e)
        fp = _entry_fingerprint(engagement_id, row)
        if fp in seen:
            continue
        seen.add(fp)
        seq += 1
        ts = row.get("ts") or ""
        action = str(row.get("event_type") or "")
        eh = _entry_hash(prev_hash, seq, ts, operator_id, action,
                         _payload_hash(_audit_payload(row)))
        prev_hash = eh
        tip = (seq, eh)
    return tip


# ── signer (mirror of core.audit_sig.sign_tip; lazy cryptography import) ─────
def _alg_for_public_key(pub, ec, rsa) -> str:
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return ALG_ECDSA_P256_SHA256
    if isinstance(pub, rsa.RSAPublicKey):
        return ALG_RSA_PKCS1_SHA256
    raise ValueError(f"unsupported operator key type: {type(pub).__name__}")


def sign_tip(private_key_pem: bytes, message: bytes) -> tuple[str, str]:
    """Sign ``message`` with the operator's PEM private key. Returns (alg, signature_b64).
    Auto-detects ECDSA-P256 vs RSA. Raises on an unsupported key type or a malformed PEM —
    the caller treats any raise as "sign unavailable" and pushes unsigned. Byte-compatible
    with ``core.audit_sig.sign_tip`` (verified by the same CP verifier)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    pub = key.public_key()
    alg = _alg_for_public_key(pub, ec, rsa)
    if alg == ALG_ECDSA_P256_SHA256:
        sig = key.sign(message, ec.ECDSA(hashes.SHA256()))
    else:
        sig = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return alg, base64.b64encode(sig).decode("ascii")


def build_tip_sig(engagement_id: str, operator_id: str, entries: list[dict],
                  client_key_path: str | None) -> dict | None:
    """Best-effort ``tip_sig`` for the /v1/audit body: compute the batch tip, load the
    operator's mTLS private key from ``client_key_path``, sign the canonical message. Returns
    ``{"alg": ..., "sig_b64": ...}`` or None on ANY failure (no/blank key path, unreadable
    key, unsupported key type, empty batch) so the push proceeds UNSIGNED. Never raises."""
    try:
        if not client_key_path:
            return None
        tip = compute_tip(engagement_id, operator_id, entries)
        if tip is None:
            return None
        seq, entry_hash = tip
        with open(client_key_path, "rb") as fh:
            key_pem = fh.read()
        message = canonical_tip_message(engagement_id, operator_id, seq, entry_hash)
        alg, sig_b64 = sign_tip(key_pem, message)
        return {"alg": alg, "sig_b64": sig_b64}
    except Exception:
        return None
