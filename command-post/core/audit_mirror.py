"""Off-box append-only MIRROR of the two audit hash chains + reconciliation.

WHY. ``core.audit_chain`` / ``core.operator_audit`` are keyless and self-anchored: an
adversary with DB/box write access can (G1) recompute a fresh, internally-consistent
chain that still passes ``verify_chain``, or (G2) delete the newest rows so the
surviving prefix still verifies. Neither is caught by recomputing hashes over the one
store that was tampered.

THE FIX. Replicate every chain entry (BOTH chains) to an append-only sink the box
cannot rewrite (prod: S3 Object Lock, GOVERNANCE mode; the CP's IAM principal gets
PutObject only — no delete, no BypassGovernanceRetention). RECONCILIATION then compares
DB vs mirror per scope: divergent entry_hash at a shared seq => G1; a seq the mirror has
but the DB lacks => G2; a seq the DB has but the mirror lacks (no divergence) =>
LOCAL_ONLY (flush pending / mirror unreachable — self-consistent but not proven). Only
the seven fields ``entry_hash`` commits to are mirrored (plus the per-operator partition
key + fingerprint); raw payload stays off-box, hashes only.

SCOPE / LIMITS. GOVERNANCE + a PutObject-only role + reconcile defeats an on-box
attacker (even root) who rewrites or truncates the DB. It does NOT stop one who also
holds a BypassGovernanceRetention credential (keep it off the box), nor prove the
operator's LOCAL log was honest before push.

READ THE IMMUTABLE ORIGINAL VERSION, NOT THE CURRENT ONE. GOVERNANCE locks existing
VERSIONS against deletion but does NOT stop a PutObject-capable principal writing a NEW
version that shadows a key — so a CURRENT-version read is unsafe (the shadow matches the
rewritten DB and the badge shows VERIFIED). ``scope_objects`` reads the EARLIEST version
and flags any key with >1 version as tamper evidence: the app never re-PUTs a key
(``put`` checks ``exists`` first), so a second version can only be an attacker. The
write-once local WORM sink has no version history (overwritten=False). Truncation of
entries the mirror NEVER received is still undetectable (see MirrorSpool.pending_for +
the LOCAL_ONLY downgrade); a persistently non-empty spool / prolonged LOCAL_ONLY is a
reliability alarm to surface.

The storage + encoding layer (records, object keys, backends, the durable spool) lives
in ``core.audit_spool`` and is re-exported here. PURE STDLIB (threading/time here). The
S3 backend lives in ``command_post/s3_sink.py`` and lazy-imports boto3, so the pure-core
+ MemoryStore suite imports neither driver.
"""

from __future__ import annotations

import threading
import time
from collections import namedtuple
from typing import Iterable
from urllib.parse import quote, unquote

from core import audit_sig
from core.audit_chain import AuditEntry
# The storage + encoding layer (records, keys, backends, spool) lives in audit_spool;
# re-exported here so callers/tests may reach it through either module (back-compat).
from core.audit_spool import (  # noqa: F401
    LocalWormBackend, MirrorSpool, ObjectExistsError, SinkBackend,
    deserialize, identity_scope_prefix, management_scope_prefix, operator_scope_prefix,
    record_key, serialize, signature_scope_prefix,
)

# 3-state verdict shared by both badges.
VERIFIED = "VERIFIED"
TAMPERED = "TAMPERED"
LOCAL_ONLY = "LOCAL_ONLY"

Verdict = namedtuple("Verdict", ("state", "reason"))


class MirrorUnreachable(Exception):
    """The off-box trust anchor could not be established — the backend could not be read, OR
    no step-ca root is pinned to chain against. Raised by ``trusted_spkis`` so the caller can
    distinguish 'mirror reachable + CA pinned but holds no CA-valid identity' (an empty set —
    do NOT fall back to the attacker-writable DB cache) from 'anchor unavailable' (fall back,
    but present the result cautiously as never fully origin-proven)."""


# --------------------------------------------------------------------------- #
# Record builders — the canonical mirror dict for each chain, serialized from the
# in-memory entry at the write choke point (never a DB read-back).
# --------------------------------------------------------------------------- #
def management_record(entry: AuditEntry) -> dict:
    """Mirror record for one MANAGEMENT-chain entry, serialized from the in-memory
    AuditEntry at the write choke point (NEVER a DB read-back), so ``ts`` is byte-
    identical to what entry_hash covered at write time."""
    return {
        "chain": "management",
        "seq": int(entry.seq),
        "ts": entry.ts,
        "operator_id": entry.operator_id,
        "action": entry.action,
        "payload_hash": entry.payload_hash,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }


def operator_record(row: dict) -> dict:
    """The mirror record for one PER-OPERATOR-chain row (partitioned by
    engagement_id+operator_id). ``action`` carries the row's event_type, matching how
    ``core.operator_audit`` chains it; ``fingerprint`` is the dedup identity."""
    return {
        "chain": "operator",
        "engagement_id": row["engagement_id"],
        "operator_id": row["operator_id"],
        "seq": int(row["seq"]),
        "ts": row.get("ts") or "",
        "action": str(row.get("event_type") or ""),
        "fingerprint": row.get("fingerprint") or "",
        "payload_hash": row["payload_hash"],
        "prev_hash": row["prev_hash"],
        "entry_hash": row["entry_hash"],
    }


def signature_record(rec: dict) -> dict:
    """Mirror record for one Phase-2 batch-tip SIGNATURE (best-effort off-box copy). Keyed
    (engagement_id, operator_id, seq) under the ``sig/`` scope; carries the tip commitment
    (entry_hash) plus the signature and the signer SPKI, so an off-box verifier can confirm
    a signed tip even if the on-box DB is later rewritten."""
    return {
        "chain": "sig",
        "engagement_id": rec["engagement_id"],
        "operator_id": rec["operator_id"],
        "seq": int(rec["seq"]),
        "entry_hash": rec.get("entry_hash") or "",
        "alg": rec.get("alg") or "",
        "sig_b64": rec.get("sig_b64") or "",
        "signer_spki_b64": rec.get("signer_spki_b64") or "",
    }


def identity_record(rec: dict) -> dict:
    """Mirror record for one enrolled OPERATOR IDENTITY (the trusted operator->key anchor).
    Keyed (operator_id, fingerprint) under the ``identity/`` scope. Carries the LEAF PEM
    (and its issuing CA chain) so the badge re-verify can CHAIN it to the pinned step-ca
    root before trusting its key — a PutObject-only attacker who plants a self-generated
    identity object is rejected because their leaf is not step-ca-issued. ``fingerprint``
    binds the record to exactly this leaf (sha256(DER)); ``spki_b64`` is kept for
    debugging/back-compat but is NEVER trusted on its own (a bare SPKI is not CA-provable).
    Written at enroll and, defence-in-depth, on the first trust-checked signed push."""
    return {
        "chain": "identity",
        "operator_id": rec["operator_id"],
        "fingerprint": (rec.get("fingerprint") or "").lower(),
        "alg": rec.get("alg") or "",
        "spki_b64": rec.get("spki_b64") or "",
        "leaf_pem": rec.get("leaf_pem") or "",
        "chain_pem": rec.get("chain_pem") or "",
    }


# --------------------------------------------------------------------------- #
# Reconciliation — the 3-state verdict over DB rows vs mirror objects for ONE scope.
# --------------------------------------------------------------------------- #
def reconcile(db_records: list[dict], mirror_records: list[dict] | None) -> Verdict:
    """Compare one scope's canonical DB records against its mirror objects
    (``mirror_records=None`` => mirror unreachable). Precedence — a real divergence always
    wins over a pending flush: TAMPERED if any shared seq has a divergent entry_hash (G1)
    or the mirror holds a seq the DB lacks (G2); LOCAL_ONLY if the DB is merely ahead of
    the mirror (flush pending) or the mirror was unreachable/empty for a non-empty DB;
    VERIFIED only when every DB seq is mirrored 1:1 and the mirror holds nothing extra."""
    if mirror_records is None:
        # Unreachable mirror: we cannot prove anything off-box, so NEVER return VERIFIED —
        # not even for an empty DB. A wholesale-deletion attacker who ALSO blocks the box's
        # egress presents as exactly "empty DB + unreachable mirror"; treating that as clean
        # masks total erasure. Only a REACHABLE-and-empty mirror over an empty DB is provably
        # clean, and that is the reconcile([], []) path below (returns VERIFIED).
        return Verdict(LOCAL_ONLY, "mirror unreachable")

    db_by_seq = {int(r["seq"]): r for r in db_records}
    mir_by_seq = {int(r["seq"]): r for r in mirror_records}

    # G1: same seq, divergent entry_hash => the DB entry was rewritten.
    for seq, mrec in mir_by_seq.items():
        drec = db_by_seq.get(seq)
        if drec is not None and drec.get("entry_hash") != mrec.get("entry_hash"):
            return Verdict(TAMPERED, f"entry_hash diverges at seq {seq}")

    # G2: the mirror has a seq the DB no longer has => the DB tail was truncated.
    extra_in_mirror = set(mir_by_seq) - set(db_by_seq)
    if extra_in_mirror:
        return Verdict(TAMPERED, f"mirror holds seq the DB lacks: {sorted(extra_in_mirror)[:5]}")

    # No divergence. If the DB is ahead of the mirror, the flush is pending/unreachable.
    missing_in_mirror = set(db_by_seq) - set(mir_by_seq)
    if missing_in_mirror:
        return Verdict(LOCAL_ONLY, f"{len(missing_in_mirror)} DB seq not yet mirrored")

    return Verdict(VERIFIED, "reconciled")


# --------------------------------------------------------------------------- #
# MirrorSink — the facade the store hooks and the badge endpoints talk to.
# --------------------------------------------------------------------------- #
class MirrorSink:
    """Wires a spool + a backend and exposes enqueue + reconcile + the 3-state badge
    helpers. Enqueue is best-effort and NEVER raises into the caller (a push must not
    fail because the mirror is down). Reconcile degrades to LOCAL_ONLY on any backend
    read error rather than 500-ing the badge."""

    enabled = True

    def __init__(self, backend: SinkBackend, spool: MirrorSpool, *,
                 synchronous: bool = True, min_flush_interval: float = 2.0,
                 verdict_ttl: float = 2.0, stepca_roots: bytes = b"") -> None:
        self._backend = backend
        self._spool = spool
        # Pinned step-ca root/intermediate PEM bundle (H1 trust anchor). trusted_spkis
        # chains each enrolled identity leaf to this before trusting its key; b'' means no
        # CA is pinned, so nothing off-box is trusted (fail closed — no green "Signed").
        self._stepca_roots = stepca_roots or b""
        # Local FS backend flushes inline (fast, deterministic for tests). A network
        # backend (S3) flushes on a background thread so a slow/unreachable PUT never
        # sits in the request path.
        self._synchronous = synchronous
        self._flush_lock = threading.Lock()
        self._flush_thread: threading.Thread | None = None
        # Retry backoff (async path only): a persistently-down backend is not re-hit on
        # every enqueue. The synchronous local path always flushes inline.
        self._min_flush_interval = max(0.0, float(min_flush_interval))
        self._flush_wake = threading.Event()
        # Short-TTL per-scope reconcile cache so rapid /v1/metrics polls don't re-scan the
        # whole mirror every refresh. Keyed on the scope prefix + a DB signature, so ANY DB
        # change busts it at once; the TTL only bounds staleness for mirror-side changes (a
        # landed flush / a version shadow), which enqueue-invalidation + a short TTL keep honest.
        self._verdict_ttl = max(0.0, float(verdict_ttl))
        self._verdict_cache: dict[str, tuple[float, tuple, Verdict]] = {}
        self._cache_lock = threading.Lock()

    # -- write path (best-effort, never raises) -----------------------------
    def enqueue_management(self, entry: AuditEntry) -> None:
        self._enqueue(management_record(entry))

    def enqueue_operator(self, row: dict) -> None:
        self._enqueue(operator_record(row))

    def enqueue_signature(self, rec: dict) -> None:
        """Publish a Phase-2 signed-tip record off-box (best-effort, never raises)."""
        self._enqueue(signature_record(rec))

    def enqueue_identity(self, rec: dict) -> None:
        """Publish an enrolled operator IDENTITY (operator->key anchor) off-box (best-effort,
        never raises). Write-once per (operator, fingerprint): the first enrolled SPKI for a
        fingerprint wins, and a fingerprint is the hash of the cert carrying exactly one key,
        so a second version could only be an attacker (flagged by trusted_spkis)."""
        self._enqueue(identity_record(rec))

    def _enqueue(self, record: dict) -> None:
        try:
            self._spool.enqueue(record)
        except Exception:
            return  # durable-spool write failed; the badge will read LOCAL_ONLY
        # A fresh enqueue changes the mirror-pending picture for its scope; bust the
        # cached verdict so the next reconcile re-scans rather than serving a stale one.
        self._invalidate(record_key(record))
        self._auto_flush()

    def _invalidate(self, key: str) -> None:
        """Bust the reconcile cache. An empty key means "a flush landed, mirror state may
        have changed for any scope" -> clear all; a specific object key clears only the
        scope(s) whose prefix it falls under."""
        with self._cache_lock:
            if not key:
                self._verdict_cache.clear()
                return
            for prefix in list(self._verdict_cache):
                if key.startswith(prefix):
                    self._verdict_cache.pop(prefix, None)

    def _auto_flush(self) -> None:
        if self._synchronous:
            try:
                self._spool.flush(self._backend)
            except Exception:
                pass
            return
        # Background single-flight flush for network backends, rate-limited so a down
        # backend isn't retried on every enqueue. The spawn decision here and the
        # flusher's exit decision are BOTH taken under _flush_lock, so a record enqueued
        # as a flusher winds down can never be stranded: either this sees a live thread
        # (nudged awake to re-observe the non-empty spool under the same lock) or it sees
        # the handle already cleared and spawns a fresh flusher.
        with self._flush_lock:
            if self._flush_thread is not None and self._flush_thread.is_alive():
                self._flush_wake.set()  # wake a backoff-sleeping flusher to re-check now
                return
            t = threading.Thread(target=self._bg_flush, name="mirror-flush", daemon=True)
            self._flush_thread = t
            t.start()

    def _bg_flush(self) -> None:
        # Drain, then RE-CHECK the spool UNDER _flush_lock: if work remains (backend was
        # down / new records arrived mid-flush) keep retrying at the backoff interval,
        # single-flight, until drained. The terminal check and the handle-clear are atomic
        # with _auto_flush's spawn check (same lock), closing the tail-exit race where a
        # record enqueued between an empty-spool observation and thread death would strand
        # until the next push. With interval 0 (tests) this makes exactly one pass.
        while True:
            self._flush_wake.clear()  # arm BEFORE flushing so an enqueue after this wakes us
            try:
                self._spool.flush(self._backend)
                self._invalidate("")  # a landed flush changes every scope's mirror state
            except Exception:
                pass
            with self._flush_lock:
                try:
                    still_pending = bool(self._spool.pending())
                except Exception:
                    still_pending = False
                if not still_pending or self._min_flush_interval <= 0:
                    # Release the single-flight slot UNDER the lock, so a concurrent
                    # _auto_flush spawns a fresh flusher for any record arriving after this
                    # (interval 0: next enqueue re-arms; interval > 0: drained, done).
                    self._flush_thread = None
                    return
            self._flush_wake.wait(self._min_flush_interval)

    def flush(self) -> int:
        """Drain the spool synchronously (used by tests and any explicit sweep)."""
        n = self._spool.flush(self._backend)
        self._invalidate("")
        return n

    # -- read / reconcile path ----------------------------------------------
    def _read_scope(self, prefix: str) -> tuple[list[dict] | None, str | None]:
        """Read one scope via scope_objects (the IMMUTABLE-version seam). Returns
        (records, overwritten_key): records is None if the backend was unreachable;
        overwritten_key names the first key found with >1 version (tamper evidence)."""
        out: list[dict] = []
        overwritten_key: str | None = None
        try:
            for key, data, overwritten in self._backend.scope_objects(prefix):
                if overwritten and overwritten_key is None:
                    overwritten_key = key
                if data is not None:
                    out.append(deserialize(data))
        except Exception:
            return None, None  # unreachable => caller maps to LOCAL_ONLY
        out.sort(key=lambda r: int(r["seq"]))
        return out, overwritten_key

    def _reconcile_scope(self, prefix: str, db_records: list[dict]) -> Verdict:
        mirror, overwritten_key = self._read_scope(prefix)
        # A key with more than one version is an attacker shadowing the immutable
        # original — TAMPERED even if the earliest version still matches the DB.
        if overwritten_key is not None:
            return Verdict(TAMPERED, f"mirror key overwritten (>1 version) at {overwritten_key}")
        return reconcile(db_records, mirror)

    def _reconcile_cached(self, prefix: str, db_records: list[dict]) -> Verdict:
        # Signature over EVERY entry_hash (in-memory, cheap) so ANY DB change — including a
        # mid-chain forge that leaves length + tip unchanged — busts the cache at once. The
        # TTL then only bounds staleness for mirror-side changes (a landed flush / a version
        # shadow), which enqueue-invalidation + a short TTL keep honest. The cache still
        # saves the expensive part: the O(chain) S3 round-trips of a re-scan.
        sig = tuple(r.get("entry_hash", "") for r in db_records)
        now = time.monotonic()
        with self._cache_lock:
            ent = self._verdict_cache.get(prefix)
            if ent is not None and ent[0] > now and ent[1] == sig:
                return ent[2]
        verdict = self._reconcile_scope(prefix, db_records)
        if self._verdict_ttl > 0:
            with self._cache_lock:
                self._verdict_cache[prefix] = (now + self._verdict_ttl, sig, verdict)
        return verdict

    def reconcile_management(self, db_entries: Iterable[AuditEntry]) -> Verdict:
        db_records = [management_record(e) for e in db_entries]
        return self._reconcile_cached(management_scope_prefix(), db_records)

    def reconcile_operator(self, engagement_id: str, operator_id: str,
                           db_rows: list[dict]) -> Verdict:
        db_records = [operator_record(r) for r in db_rows]
        return self._reconcile_cached(
            operator_scope_prefix(engagement_id, operator_id), db_records)

    def mirror_operator_ids(self, engagement_id: str) -> set[str]:
        """Distinct operator_ids that have mirror records under operator/<engagement>/.
        Lets the read path notice an operator whose per-operator DB rows were deleted
        WHOLESALE (down to zero) — that operator no longer appears in the DB-driven
        groups, so without this its orphaned mirror chain would never be reconciled."""
        prefix = f"operator/{quote(str(engagement_id), safe='')}/"
        ops: set[str] = set()
        try:
            for key in self._backend.iter_keys(prefix):
                rest = key[len(prefix):]
                seg = rest.split("/", 1)[0]
                if seg:
                    ops.add(unquote(seg))
        except Exception:
            return set()
        return ops

    # -- Phase-2 trust anchor: the immutable enrolled operator->key records ---
    def trusted_spkis(self, operator_id: str) -> set[str]:
        """The set of enrolled leaf SPKIs (DER, b64) trusted to re-verify ``operator_id``'s
        tip signatures — the ROOT the badge anchors to (H1). An identity object is trusted
        ONLY when ALL of: it is a single version (a >1-version key is an attacker shadow and
        is ignored); it carries a leaf PEM whose sha256(DER) equals the record's bound
        ``fingerprint``; and that leaf CHAINS to the pinned step-ca root bundle. A
        PutObject-only attacker who plants a self-generated identity object is therefore
        rejected (they hold no step-ca leaf and cannot mint one).

        RAISES ``MirrorUnreachable`` when the off-box anchor cannot be established — either
        the backend read fails OR no step-ca root is pinned — so the caller falls back to the
        cautioned DB-cache path ("signed_local") rather than reading a false "invalid" over an
        honestly-signed tip. A REACHABLE mirror with a pinned CA but no CA-valid identity for
        the operator returns an empty set (do NOT fall back to the DB cache for a green
        verdict); legacy SPKI-only / unbound / non-chaining records are skipped."""
        prefix = identity_scope_prefix(operator_id)
        roots = self._stepca_roots
        if not roots:
            # No pinned CA => nothing is CA-provable. Signal 'anchor unavailable' so the badge
            # degrades to the cautioned "signed_local", not a false tamper alarm.
            raise MirrorUnreachable("no step-ca roots pinned")
        try:
            records = list(self._backend.scope_objects(prefix))
        except Exception as e:
            raise MirrorUnreachable(str(e)) from e
        out: set[str] = set()
        for _key, data, overwritten in records:
            if overwritten or data is None:
                continue  # >1 version => attacker shadow; ignore, do not trust
            try:
                rec = deserialize(data)
            except Exception:
                continue
            leaf_pem = (rec.get("leaf_pem") or "").encode("utf-8")
            fp = (rec.get("fingerprint") or "").lower()
            if not leaf_pem or not fp:
                continue  # legacy SPKI-only / unbound record: not CA-provable, skip
            if audit_sig.leaf_fingerprint_sha256(leaf_pem) != fp:
                continue  # record binds a fingerprint that isn't this leaf's
            chain_pem = (rec.get("chain_pem") or "").encode("utf-8")
            if not audit_sig.leaf_chains_to_roots(leaf_pem, roots, chain_pem):
                continue  # not issued by the pinned step-ca => never trusted
            try:
                _alg, spki = audit_sig.leaf_spki_b64(leaf_pem)
            except Exception:
                continue
            out.add(spki)
        return out

    def mirror_signed_high_water_mark(self, engagement_id: str, operator_id: str) -> int:
        """Highest tip seq the OFF-BOX mirror still holds a signature object for, or -1 when
        none / unreachable. This survives a DB-write attacker DELETING the operator_tip_sig
        rows (H2 anti-downgrade): ever_signed stays true off the mirror even when the DB HWM
        was reset to -1, so a stripped-but-mirrored signer never reads plain 'unsigned'."""
        prefix = signature_scope_prefix(engagement_id, operator_id)
        hwm = -1
        try:
            for key in self._backend.iter_keys(prefix):
                name = key.rsplit("/", 1)[-1]
                if not name.endswith(".json"):
                    continue
                try:
                    seq = int(name[:-5])
                except ValueError:
                    continue
                if seq > hwm:
                    hwm = seq
        except Exception:
            return -1
        return hwm

    def mirror_tip_signatures(self, engagement_id: str, operator_id: str) -> list[dict]:
        """The signature records the mirror holds for one operator, read EARLIEST-version
        (immutable) so a DB-stripped signature can still be re-verified from the off-box copy.
        A key with >1 version is skipped (attacker shadow). Empty on an unreachable backend."""
        prefix = signature_scope_prefix(engagement_id, operator_id)
        out: list[dict] = []
        try:
            for _key, data, overwritten in self._backend.scope_objects(prefix):
                if overwritten or data is None:
                    continue
                out.append(deserialize(data))
        except Exception:
            return []
        out.sort(key=lambda r: int(r.get("seq", 0)))
        return out

    # -- badge state (combine the crypto verdict with reconciliation) --------
    def management_state(self, db_entries: Iterable[AuditEntry],
                         audit_ok: bool | None) -> str:
        """3-state management badge: self-inconsistent => TAMPERED; unverifiable (verify
        raised) => LOCAL_ONLY; self-consistent => VERIFIED only once it reconciles AND no
        record for this scope is still unflushed in the spool (an unflushed just-pushed
        entry could be truncated invisibly, so refuse VERIFIED -> LOCAL_ONLY)."""
        if audit_ok is False:
            return TAMPERED
        if audit_ok is None:
            return LOCAL_ONLY
        state = self.reconcile_management(db_entries).state
        if state == VERIFIED and self._spool.pending_for(management_scope_prefix()):
            return LOCAL_ONLY
        return state

    def operator_state(self, engagement_id: str, operator_id: str,
                       db_rows: list[dict], verified: bool | None) -> str | None:
        """3-state for one operator's Audit-tab badge. Returns None for the empty case
        (verified is None) so the existing 'empty' rendering is untouched."""
        if verified is None:
            return None
        if verified is False:
            return TAMPERED
        state = self.reconcile_operator(engagement_id, operator_id, db_rows).state
        if state == VERIFIED and self._spool.pending_for(
                operator_scope_prefix(engagement_id, operator_id)):
            return LOCAL_ONLY
        return state
