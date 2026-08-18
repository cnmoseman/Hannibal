"""S3 backend for the off-box audit mirror (deploy path; NOT exercised by pytest).

This is the production twin of ``core.audit_spool.LocalWormBackend``. It implements the
same ``SinkBackend`` contract over an S3 bucket, using ONLY ``put_object`` /
``head_object`` / ``get_object`` / ``list_objects_v2`` / ``list_object_versions`` —
never delete, never a retention override. Reconciliation reads the EARLIEST immutable
version of each key (see ``scope_objects``): a current-version read would be defeated by
an on-box attacker who has s3:PutObject and shadows each entry with a new version.
The append-only, tamper-resistant guarantee comes from the bucket + IAM setup, which
this code assumes and the deploy runbook (docs/deploy-aws.md) provisions:

  * The bucket is created with S3 Object Lock ENABLED (irreversible; must be set at
    bucket creation) and a DEFAULT retention in GOVERNANCE mode. Every PutObject then
    lands a version that cannot be overwritten or deleted for the retention window.
  * The Command Post's instance role is split into a PutObject-ONLY writer statement and
    a reconcile-read statement (s3:GetObject, s3:GetObjectVersion, s3:ListBucket,
    s3:ListBucketVersions) on THIS bucket ARN only, with NO s3:DeleteObject, NO
    s3:PutObjectRetention, and explicitly NO s3:BypassGovernanceRetention. GOVERNANCE
    (not COMPLIANCE) mode is deliberate: reading the earliest immutable version + flagging
    any key with >1 version is what beats an on-box root attacker, while a separate
    break-glass admin can still manage the bucket. An attacker who ALSO holds a
    BypassGovernanceRetention credential is out of scope (keep that credential off the box).
  * No AWS access keys live on the box — boto3's default credential chain picks up the
    EC2 instance role via IMDS (the same mechanism §8 cp-cert-refresh already uses).

boto3 is imported LAZILY inside ``__init__`` (mirroring db.py's psycopg import), so the
pure-core + MemoryStore test suite imports nothing from boto3. Add boto3 to the
``server`` optional-dependency extra, never to the top-level dependencies.
"""

from __future__ import annotations

from typing import Iterator

from core.audit_spool import ObjectExistsError, SinkBackend


class S3Backend(SinkBackend):
    """Append-only S3 sink. Keys are stored under ``prefix`` in ``bucket``. put is
    write-once at the application level: it refuses to overwrite an existing key (a
    HEAD check), and the bucket's Object Lock is the real, box-independent enforcement.

    ``client`` may be injected (a fake / stub) for unit tests; production leaves it None
    so boto3 builds one from the instance role."""

    def __init__(self, bucket: str, prefix: str = "audit-mirror/",
                 region: str = "", client=None) -> None:
        if client is not None:
            self._s3 = client
        else:
            # Lazy driver import — never at module load (pure-core tests need none).
            import boto3
            from botocore.config import Config as _BotoConfig

            # Bound every call: a hung PutObject/HeadObject must not stall the flush
            # thread (and, via the shared spool, a subsequent push) for ~60s x retries.
            cfg = _BotoConfig(connect_timeout=5, read_timeout=10,
                              retries={"max_attempts": 2, "mode": "standard"})
            self._s3 = boto3.client("s3", region_name=region or None, config=cfg)
        self._bucket = bucket
        self._prefix = prefix

    def _full_key(self, key: str) -> str:
        return f"{self._prefix}{key}"

    def put(self, key: str, data: bytes) -> None:
        full = self._full_key(key)
        # Application-level write-once. Object Lock is the authoritative guard, but a
        # cheap HEAD keeps the mirror's own semantics identical to LocalWormBackend and
        # avoids a needless PutObject on the spool's idempotent re-flush.
        if self.exists(key):
            raise ObjectExistsError(key)
        # NOTE: PutObject ONLY. No ACL, no retention override — the bucket's default
        # GOVERNANCE retention applies automatically.
        self._s3.put_object(Bucket=self._bucket, Key=full, Body=data)

    def exists(self, key: str) -> bool:
        try:
            self._s3.head_object(Bucket=self._bucket, Key=self._full_key(key))
            return True
        except Exception as e:  # botocore ClientError (404) — treat as absent.
            if _is_not_found(e):
                return False
            raise

    def get(self, key: str) -> bytes | None:
        try:
            resp = self._s3.get_object(Bucket=self._bucket, Key=self._full_key(key))
            return resp["Body"].read()
        except Exception as e:
            if _is_not_found(e):
                return None
            raise

    def iter_keys(self, prefix: str) -> Iterator[str]:
        # Strip the bucket prefix back off so callers see logical keys (matching
        # LocalWormBackend). Paginate so a large scope is fully enumerated.
        token = None
        full_prefix = self._full_key(prefix)
        while True:
            kw = {"Bucket": self._bucket, "Prefix": full_prefix}
            if token:
                kw["ContinuationToken"] = token
            resp = self._s3.list_objects_v2(**kw)
            for obj in resp.get("Contents", []):
                k = obj["Key"]
                if k.startswith(self._prefix):
                    yield k[len(self._prefix):]
            if not resp.get("IsTruncated"):
                return
            token = resp.get("NextContinuationToken")

    def scope_objects(self, prefix: str) -> Iterator[tuple[str, bytes | None, bool]]:
        """Reconcile-read: for each key under ``prefix`` yield (logical_key,
        earliest_version_bytes, overwritten). Reads the EARLIEST (first-written) version
        via list_object_versions + get_object(VersionId=...), and sets overwritten=True
        for any key with MORE THAN ONE version. This is what defeats the version-shadow
        attack: GOVERNANCE Object Lock stops deletion of existing VERSIONS but NOT a new-
        version PutObject shadowing a key. The app never legitimately re-PUTs a key
        (``put`` checks ``exists`` first and treats a collision as a no-op), so >1 version
        can ONLY be an attacker — reading the immutable original AND flagging the extra
        version both catch the shadow. Requires s3:GetObjectVersion + s3:ListBucketVersions
        (see docs/deploy-aws.md §9)."""
        full_prefix = self._full_key(prefix)
        versions_by_key: dict[str, list] = {}
        kwargs: dict = {"Bucket": self._bucket, "Prefix": full_prefix}
        while True:
            resp = self._s3.list_object_versions(**kwargs)
            for v in resp.get("Versions", []):
                versions_by_key.setdefault(v["Key"], []).append(v)
            if not resp.get("IsTruncated"):
                break
            kwargs["KeyMarker"] = resp.get("NextKeyMarker")
            kwargs["VersionIdMarker"] = resp.get("NextVersionIdMarker")
        for full_key, versions in versions_by_key.items():
            if not full_key.startswith(self._prefix):
                continue
            logical = full_key[len(self._prefix):]
            earliest = _earliest_version(versions)
            overwritten = len(versions) > 1
            try:
                resp = self._s3.get_object(Bucket=self._bucket, Key=full_key,
                                           VersionId=earliest.get("VersionId"))
                data: bytes | None = resp["Body"].read()
            except Exception as e:
                if _is_not_found(e):
                    data = None
                else:
                    raise
            yield logical, data, overwritten


def _earliest_version(versions: list) -> dict:
    """The first-written version for one key. S3 lists versions newest-first, so the
    oldest is last positionally; prefer an explicit LastModified when every version
    carries one (comparable), else fall back to that list order."""
    if versions and all(v.get("LastModified") is not None for v in versions):
        return min(versions, key=lambda v: v["LastModified"])
    return versions[-1]


def _is_not_found(exc: Exception) -> bool:
    """True if a botocore error is a 404 / NoSuchKey (object absent). Kept string-based
    so this module needs no botocore import at module load."""
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        code = str(resp.get("Error", {}).get("Code", ""))
        status = resp.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if code in {"404", "NoSuchKey", "NotFound"} or status == 404:
            return True
    return exc.__class__.__name__ in {"NoSuchKey", "404"}
