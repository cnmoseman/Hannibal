"""Storage + encoding layer for the off-box audit mirror.

This holds everything BELOW the reconcile/badge logic in ``core.audit_mirror``: the
canonical JSONL record encoding, the append-only object-key scheme, the write-once
``SinkBackend`` contract + its local filesystem WORM implementation, and the durable,
crash-safe ``MirrorSpool`` queue of pending mirror writes. ``core.audit_mirror`` imports
and re-exports these, so callers/tests may reach them through either module.

PURE STDLIB (json/os/threading). No boto3/psycopg — the S3 backend that implements the
same ``SinkBackend`` contract lives in ``command_post/s3_sink.py`` and lazy-imports boto3.
"""

from __future__ import annotations

import json
import os
import threading
from typing import Iterator
from urllib.parse import quote


# --------------------------------------------------------------------------- #
# Canonical, byte-stable serialization (one JSON object per entry, JSONL). The record
# carries exactly what entry_hash commits to, so a verifier can recompute the chain from
# the mirror alone and diff entry_hash against the DB.
# --------------------------------------------------------------------------- #
def serialize(record: dict) -> bytes:
    """Canonical JSON line (sorted keys, tight separators, trailing newline) — byte-
    identical across runs, so the mirror is content-addressed on it."""
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def deserialize(data: bytes) -> dict:
    return json.loads(data.decode("utf-8"))


def _q(s: str) -> str:
    """Percent-encode one object-key path segment so an arbitrary engagement/operator id
    can never escape its scope directory or collide with '/'. safe='' encodes slashes."""
    return quote(str(s), safe="")


def management_scope_prefix() -> str:
    return "management/"


def operator_scope_prefix(engagement_id: str, operator_id: str) -> str:
    return f"operator/{_q(engagement_id)}/{_q(operator_id)}/"


def signature_scope_prefix(engagement_id: str, operator_id: str) -> str:
    """Scope for Phase-2 batch-tip SIGNATURE records — a distinct top-level prefix from
    the operator CHAIN scope so a signature object can never be mistaken for (or collide
    with) a chain entry at the same seq. Not reconciled (reconcile walks management/ and
    operator/ only); this is a best-effort off-box copy of the signed tip that the badge
    RE-VERIFIES a DB-stripped-but-mirrored signature against."""
    return f"sig/{_q(engagement_id)}/{_q(operator_id)}/"


def identity_scope_prefix(operator_id: str) -> str:
    """Scope for the Phase-2 enrolled-IDENTITY records — the trusted operator->key anchor.
    One object per (operator, cert fingerprint) written at enroll (and, defence-in-depth,
    on the first trust-checked signed push), carrying the leaf SPKI. This is the ROOT the
    badge re-verify trusts: an on-box DB-write attacker cannot forge a 'signed' verdict
    because they cannot write this immutable off-box record (S3 Object Lock, PutObject-only)
    nor the enrolled key it binds. Keyed by fingerprint (not seq), so a cert rotation adds a
    new record rather than shadowing an existing one."""
    return f"identity/{_q(operator_id)}/"


def record_key(record: dict) -> str:
    """The append-only object key for a record: one key per (scope, seq) — except an
    IDENTITY record, which is keyed by (operator, fingerprint) since it has no seq. seq is
    zero-padded so lexical listing matches numeric order. Write-once per key is what
    makes a second PUT of the same entry a no-op and an overwrite a detectable event."""
    chain = record.get("chain")
    if chain == "identity":
        # Identity records have no seq; one immutable object per enrolled cert fingerprint.
        return f"{identity_scope_prefix(record['operator_id'])}{_q(record['fingerprint'])}.json"
    seq = int(record["seq"])
    if chain == "operator":
        prefix = operator_scope_prefix(record["engagement_id"], record["operator_id"])
    elif chain == "sig":
        prefix = signature_scope_prefix(record["engagement_id"], record["operator_id"])
    else:
        prefix = management_scope_prefix()
    return f"{prefix}{seq:012d}.json"


# --------------------------------------------------------------------------- #
# Sink backend interface + the local filesystem WORM backend (all tests use it).
# --------------------------------------------------------------------------- #
class ObjectExistsError(Exception):
    """A key already exists. The mirror is write-once (append-only), so an overwrite is
    refused — emulating S3 Object Lock. Callers that legitimately re-PUT the same entry
    (spool re-flush) treat this as a no-op, never a failure."""


class SinkBackend:
    """Append-only object sink. Implementations: ``LocalWormBackend`` (tests / dev) and
    ``command_post.s3_sink.S3Backend`` (deploy). put is write-once; there is no delete."""

    def put(self, key: str, data: bytes) -> None:
        raise NotImplementedError

    def exists(self, key: str) -> bool:
        raise NotImplementedError

    def get(self, key: str) -> bytes | None:
        raise NotImplementedError

    def iter_keys(self, prefix: str) -> Iterator[str]:
        raise NotImplementedError

    def scope_objects(self, prefix: str) -> Iterator[tuple[str, bytes | None, bool]]:
        """Reconcile-read seam: yield (key, authoritative_bytes, overwritten), reading the
        IMMUTABLE ORIGINAL version — a current-version read is defeated by a PutObject-
        capable attacker shadowing the key (GOVERNANCE Object Lock protects existing
        VERSIONS from deletion, NOT a key from a new-version PutObject). Default = write-
        once backend with no version history (overwritten always False); S3Backend
        OVERRIDES it to read the earliest version and flag any key with >1 version."""
        for key in self.iter_keys(prefix):
            yield key, self.get(key), False


class LocalWormBackend(SinkBackend):
    """Filesystem append-only sink. Write-once: ``put`` of an existing key RAISES
    (never overwrites), emulating Object Lock so tests exercise the same contract the
    S3 backend enforces in prod. Keys are '/'-separated and map to a directory tree
    under ``root``. TEST/DEV ONLY — it is on-box and provides no real tamper resistance."""

    def __init__(self, root: str) -> None:
        self._root = os.path.abspath(root)

    def _path(self, key: str) -> str:
        # Split on the logical '/' and rejoin with the OS separator under root. Keys are
        # produced by record_key with percent-encoded segments, so no segment contains a
        # raw separator and none can escape root.
        return os.path.join(self._root, *key.split("/"))

    def put(self, key: str, data: bytes) -> None:
        path = self._path(key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            # O_EXCL makes the write-once check atomic against a concurrent writer:
            # the create fails if the file already exists.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError as e:
            raise ObjectExistsError(key) from e
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

    def exists(self, key: str) -> bool:
        return os.path.exists(self._path(key))

    def get(self, key: str) -> bytes | None:
        try:
            with open(self._path(key), "rb") as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def iter_keys(self, prefix: str) -> Iterator[str]:
        base = self._path(prefix)
        # A scope prefix ends in '/', so base is a directory; walk it and re-derive the
        # logical key (posix-joined) relative to root.
        start = base if os.path.isdir(base) else self._root
        for dirpath, _dirs, files in os.walk(start):
            for name in files:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, self._root).replace(os.sep, "/")
                if rel.startswith(prefix):
                    yield rel


# --------------------------------------------------------------------------- #
# Durable local spool — the append-only queue of pending mirror writes.
# --------------------------------------------------------------------------- #
class MirrorSpool:
    """A crash-safe, append-only spool of records awaiting a mirror PUT.

    ``enqueue`` appends one canonical record as a JSON line and fsyncs it (durable against
    process crash AND power loss before any flush). ``flush`` drains to a backend, keeping
    only records that could NOT be PUT, and rewrites atomically (temp + fsync + replace +
    dir fsync). Flush is idempotent: a PUT of an already-mirrored key is a no-op, so a
    re-run after a crash mid-drain re-does only no-ops then trims.

    NON-BLOCKING: flush NEVER holds the append lock across a network PUT. It snapshots
    pending under the lock, releases it, does exists()/put() with NO lock held, then
    re-acquires to re-read the CURRENT spool and drop only the successfully-flushed keys —
    preserving records enqueue() appended during the network window. So a concurrent
    enqueue (the push path) is never blocked by an in-flight flush.

    BOUNDED: on rewrite at most ``max_records`` (newest) are kept; older are dropped
    (reconcile still reports LOCAL_ONLY/divergence from the DB side)."""

    def __init__(self, path: str, max_records: int = 100_000) -> None:
        self._path = os.path.abspath(path)
        self._lock = threading.Lock()
        self._max_records = int(max_records) if max_records else 0
        os.makedirs(os.path.dirname(self._path), exist_ok=True)

    def enqueue(self, record: dict) -> None:
        line = serialize(record)
        with self._lock:
            with open(self._path, "ab") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())  # durable before any flush is attempted

    def pending(self) -> list[dict]:
        with self._lock:
            return self._read_locked()

    def pending_for(self, prefix: str) -> list[dict]:
        """Pending records whose object key falls under ``prefix`` (one scope). A
        non-empty result means an entry for that scope was pushed but is not yet durably
        mirrored, so the badge must not read VERIFIED for it."""
        return [r for r in self.pending() if record_key(r).startswith(prefix)]

    def _read_locked(self) -> list[dict]:
        try:
            with open(self._path, "rb") as fh:
                raw = fh.read()
        except FileNotFoundError:
            return []
        out: list[dict] = []
        for ln in raw.splitlines():
            if ln.strip():
                out.append(deserialize(ln))
        return out

    def flush(self, backend: SinkBackend) -> int:
        """PUT each pending record; drop the ones that land, keep the ones that don't.
        Returns the number flushed this call. The append lock is NOT held across any
        network I/O (see the class docstring)."""
        with self._lock:
            records = self._read_locked()
        if not records:
            return 0
        # -- network window: NO lock held, so a concurrent enqueue never blocks --------
        flushed_keys: set[str] = set()
        flushed = 0
        for rec in records:
            key = record_key(rec)
            try:
                if backend.exists(key):
                    flushed += 1
                    flushed_keys.add(key)
                    continue
                backend.put(key, serialize(rec))
                flushed += 1
                flushed_keys.add(key)
            except ObjectExistsError:
                # Someone/we already wrote this key — idempotent success.
                flushed += 1
                flushed_keys.add(key)
            except Exception:
                # Mirror unreachable for this record — keep it for the next flush.
                pass
        # -- re-acquire, re-read CURRENT spool, drop ONLY the flushed keys -------------
        with self._lock:
            current = self._read_locked()
            remaining = [r for r in current if record_key(r) not in flushed_keys]
            self._rewrite_locked(remaining)
        return flushed

    def _rewrite_locked(self, records: list[dict]) -> None:
        if self._max_records and len(records) > self._max_records:
            records = records[-self._max_records:]  # bounded: drop oldest
        tmp = self._path + ".tmp"
        with open(tmp, "wb") as fh:
            for rec in records:
                fh.write(serialize(rec))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)  # atomic
        # fsync the directory so the rename itself survives power loss.
        try:
            dfd = os.open(os.path.dirname(self._path), os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass  # some filesystems refuse a dir fsync — the replace is still atomic
