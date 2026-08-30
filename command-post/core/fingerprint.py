"""Cross-operator finding reconciliation.

Mirrors Hannibal's src/findings_store.py dedup model: a finding's identity is
its deterministic ``fingerprint`` (sha256 over engagement_id + source + identity
parts). The same finding — rescanned or seen by a different operator — carries
the same fingerprint. The Command Post's aggregate merge key is
``(engagement_id, fingerprint)``: two operators reporting the same fingerprint
collapse to ONE aggregate row whose ``reported_by`` is the UNION of operator ids.

Identity (engagement_id, source, fingerprint) is immutable. Mutable display
fields (severity, title, asset, last_seen, data) refresh "freshest wins" — the
report with the newest ``last_seen`` supplies them. ``first_seen`` is the min.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable


# last_seen/first_seen are client-supplied and NOT assumed to be normalized, so we
# never compare them as raw strings: mixed UTC offsets (e.g. "...10:00+05:00" vs
# "...09:00Z") make lexical order disagree with chronological order. parse_instant
# + _newer below decide freshness on the actual instant.


def parse_instant(ts: str) -> datetime | None:
    """Parse an ISO-8601 timestamp to an aware UTC datetime, or None if unparseable.

    Unparseable / empty input returns None; callers treat that as "oldest" so
    garbage can never win freshest-wins.
    """
    if not isinstance(ts, str) or not ts.strip():
        return None
    s = ts.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _newer(a: str, b: str) -> bool:
    """True iff last_seen ``a`` is STRICTLY chronologically newer than ``b``.

    Unparseable ``a`` never wins; unparseable ``b`` always loses to a parseable ``a``.
    """
    ia, ib = parse_instant(a), parse_instant(b)
    if ia is None:
        return False
    if ib is None:
        return True
    return ia > ib

@dataclass(frozen=True)
class Finding:
    """One operator's report of one finding at one point in time (immutable)."""
    engagement_id: str
    fingerprint: str
    source: str
    severity: str
    title: str
    asset: str
    operator_id: str
    last_seen: str
    data: dict = field(default_factory=dict)
    # Retraction signal (CP gap #1): this operator has retracted this finding (deactivated /
    # false-positive / out-of-scope on HC). withdrawn_reason names which; status_updated_at is
    # a monotonic stamp used only for the push idempotency key (never stored on the aggregate).
    withdrawn: bool = False
    withdrawn_reason: str = ""
    status_updated_at: str = ""


@dataclass
class AggFinding:
    """Reconciled cross-operator row keyed by (engagement_id, fingerprint)."""
    engagement_id: str
    fingerprint: str
    source: str
    severity: str
    title: str
    asset: str
    reported_by: set[str]
    first_seen: str
    last_seen: str
    data: dict
    # Which operator set the current `data` (the host blob + enrichment). At a last_seen TIE
    # only this owner may change the data — so an operator can edit/revert their own host data
    # and a co-reporter can't wipe it — while a strictly-newer scan transfers ownership
    # (freshest-wins). Empty on legacy rows; the next writer then claims it.
    data_operator: str = ""
    # Operator triage: a finding enters reports only when explicitly promoted. STICKY
    # across re-pushes (a re-collect must never clobber a human decision), so merge
    # preserves it and set_promoted is the only thing that flips it.
    promoted: bool = False
    # Retraction / withdrawal (CP gaps #1 + #2). withdrawn_by mirrors reported_by: an operator
    # is added when they retract, and reported_by is NEVER shrunk (their past assertion stays
    # auditable). `withdrawn` is the derived, materialized visibility flag (see _derive_withdrawn):
    # True hides the finding from active lead views while the row + full history persist.
    # lead_withdrawn is a SEPARATE, sticky, lead-owned hide (gap #2) OR-ed into `withdrawn`; an
    # operator re-push can never clear it.
    withdrawn_by: set[str] = field(default_factory=set)
    withdrawn: bool = False
    lead_withdrawn: bool = False
    withdrawn_reason: str = ""
    withdrawn_at: str = ""


def compute_fingerprint(engagement_id: str, source: str, *identity_parts: str) -> str:
    """Deterministic finding identity (mirrors Hannibal's field-separated sha256).

    Kept here so the prototype can synthesize fingerprints for tests/fixtures the
    same way the app does; production findings already arrive pre-fingerprinted.
    """
    sep = "\x1f"
    raw = sep.join([engagement_id, source, *[str(p) for p in identity_parts]])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def agg_key(x) -> tuple[str, str]:
    """Merge key for both Finding and AggFinding: (engagement_id, fingerprint)."""
    return (x.engagement_id, x.fingerprint)


def _clone(agg: AggFinding) -> AggFinding:
    # Copy-on-write so we never mutate the caller's existing aggregate map.
    return AggFinding(
        engagement_id=agg.engagement_id,
        fingerprint=agg.fingerprint,
        source=agg.source,
        severity=agg.severity,
        title=agg.title,
        asset=agg.asset,
        reported_by=set(agg.reported_by),
        first_seen=agg.first_seen,
        last_seen=agg.last_seen,
        data=dict(agg.data),
        data_operator=agg.data_operator,  # data-ownership survives the copy-on-write merge
        promoted=agg.promoted,  # sticky triage survives the copy-on-write merge
        withdrawn_by=set(agg.withdrawn_by),  # DEEP-copy the set — aliasing would corrupt the caller's map
        withdrawn=agg.withdrawn,
        lead_withdrawn=agg.lead_withdrawn,
        withdrawn_reason=agg.withdrawn_reason,
        withdrawn_at=agg.withdrawn_at,
    )


def _derive_withdrawn(agg: AggFinding) -> bool:
    """Materialized visibility: a finding is hidden when a lead withdrew it, OR when every
    operator who reported it has also withdrawn it (reported_by non-empty and fully covered by
    withdrawn_by). One still-asserting reporter keeps it visible. reported_by is never shrunk,
    so this is a pure read-time derivation over two monotonic-per-operator sets."""
    return agg.lead_withdrawn or (bool(agg.reported_by) and agg.reported_by <= agg.withdrawn_by)


def merge(existing: dict[tuple, AggFinding],
          incoming: Iterable[Finding]) -> tuple[dict[tuple, AggFinding], dict]:
    """Fold ``incoming`` findings into a copy of ``existing``.

    Returns ``(new_aggregate_map, delta)`` where
    ``delta = {"new", "updated", "operators_added", "changed"}``. Freshest
    ``last_seen`` wins for mutable display fields; ``reported_by`` unions;
    ``first_seen`` mins. The input map is never mutated.

    ``delta["new"]``/``["updated"]`` stay integer counts; ``delta["changed"]``
    is the list of fingerprints this batch NEW-created or actually mutated. It
    is the authoritative "what really changed" set: a re-push of byte-identical
    findings leaves the aggregate untouched, so it neither counts as updated nor
    appears in ``changed``. app.py's push handler pulls it out to append event-log
    rows ONLY for findings that changed (not one per finding in the whole batch).
    """
    result: dict[tuple, AggFinding] = {k: _clone(v) for k, v in existing.items()}
    delta = {"new": 0, "updated": 0, "operators_added": 0}
    # Fingerprints that were new-created or genuinely mutated by this batch. A dict
    # (over a set) both dedups a fingerprint that recurs within one batch AND keeps
    # first-touch order stable, which the tests read back deterministically.
    changed: dict[str, None] = {}

    for f in incoming:
        key = agg_key(f)
        agg = result.get(key)
        if agg is None:
            new = AggFinding(
                engagement_id=f.engagement_id,
                fingerprint=f.fingerprint,
                source=f.source,
                severity=f.severity,
                title=f.title,
                asset=f.asset,
                reported_by={f.operator_id},
                first_seen=f.last_seen,
                last_seen=f.last_seen,
                data=dict(f.data),
                # First writer owns the data — UNLESS it arrives already withdrawn, in which case
                # it is ownerless (matches the existing-aggregate withdraw path, so a co-reporter
                # who later un-hides it can claim ownership at a tie).
                data_operator=("" if f.withdrawn else f.operator_id),
                # A never-seen finding can arrive already withdrawn (added then retracted before
                # its first sync): still record the fact — reported_by={op}, withdrawn_by={op} —
                # so the row is on the record but derives withdrawn=True (hidden).
                withdrawn_by=({f.operator_id} if f.withdrawn else set()),
                withdrawn_reason=(f.withdrawn_reason if f.withdrawn else ""),
            )
            new.withdrawn = _derive_withdrawn(new)
            result[key] = new
            delta["new"] += 1
            delta["operators_added"] += 1
            changed[f.fingerprint] = None
            continue

        # Existing aggregate: only count it as an update if a field ACTUALLY changes.
        # A re-push identical to what is already stored (same operator, no fresher
        # last_seen, no earlier first_seen) must leave the aggregate — and the delta —
        # untouched, so "updated" reflects real activity, not merely touched rows.
        mutated = False
        if f.operator_id not in agg.reported_by:
            agg.reported_by.add(f.operator_id)
            delta["operators_added"] += 1
            mutated = True

        # Per-operator withdrawal (gap #1). A retraction adds the operator to withdrawn_by; a
        # re-assertion (a not-withdrawn push from an operator who had withdrawn) removes them.
        # reported_by is NEVER shrunk, and withdrawn_by is monotonic per operator, so there is no
        # A<->B flap. When the current data owner withdraws, clear ownership so enrichment does
        # not freeze under a departed owner (a strictly-fresher push from a live reporter reclaims).
        if f.withdrawn and f.operator_id not in agg.withdrawn_by:
            agg.withdrawn_by.add(f.operator_id)
            agg.withdrawn_reason = f.withdrawn_reason
            mutated = True
        elif (not f.withdrawn) and f.operator_id in agg.withdrawn_by:
            agg.withdrawn_by.discard(f.operator_id)   # re-assertion: this operator asserts it again
            mutated = True

        # Freshest wins for the finding's DISPLAY identity fields (strictly newer INSTANT only).
        newer = _newer(f.last_seen, agg.last_seen)
        if newer:
            agg.last_seen = f.last_seen
            agg.source = f.source
            agg.severity = f.severity
            agg.title = f.title
            agg.asset = f.asset
            # Ownership follows FRESHNESS, not just data changes: a strictly-newer scan becomes the
            # data owner even when the bytes match, so the freshest scanner can then edit at a later
            # same-instant tie (otherwise a newer identical push would leave the stale owner in place
            # and block the fresh scanner's next change). last_seen is monotonic, so this never flaps.
            agg.data_operator = f.operator_id
            mutated = True

        # `data` (the finding's enrichment AND the per-asset host blob it carries) must refresh
        # when it CHANGES even if last_seen didn't advance — otherwise a host-level edit (e.g. an
        # operator adding a CVE, which changes data.host but not the carrier finding's last_seen,
        # often "") never propagated. Multi-operator convergence WITHOUT flapping: a strictly-newer
        # scan wins (freshest); at a last_seen TIE only the current data OWNER may change it, so an
        # operator can edit/revert their own host data and a co-reporter can neither seize nor wipe
        # it. Ownership transfers only via a strictly-newer push (or the first writer / a legacy
        # ownerless row). A strictly-OLDER push never overwrites a fresher one. This is stable
        # (no A<->B flap) and lets any operator manage the host data they contributed.
        # At a tie, ONLY the current owner may change the data. We deliberately do NOT let an
        # ownerless (data_operator == "") row be claimed at a tie — that would let any co-reporter
        # wipe legacy data during a migration window. New rows always have an owner (first writer),
        # legacy rows are backfilled (migration 007), and a strictly-newer scan always claims
        # ownership above — so an unowned row still becomes owned via freshness, never via a tie.
        older = _newer(agg.last_seen, f.last_seen)
        if (not older) and dict(f.data) != agg.data \
                and (newer or f.operator_id == agg.data_operator):
            agg.data = dict(f.data)
            agg.data_operator = f.operator_id
            mutated = True

        # Oldest sighting wins for first_seen (again by instant, not string order).
        if _newer(agg.first_seen, f.last_seen):
            agg.first_seen = f.last_seen
            mutated = True

        # A withdrawing operator must never remain the data OWNER — even if THIS push also
        # advanced last_seen (the freshness block above re-seizes ownership on a strictly-newer
        # scan). Clear it here, after ownership has settled, so enrichment isn't frozen under an
        # operator who retracted; the next fresher push from a live reporter reclaims it.
        if f.withdrawn and agg.data_operator == f.operator_id:
            agg.data_operator = ""
            mutated = True

        # Recompute the materialized visibility flag from the (possibly changed) reported_by /
        # withdrawn_by sets. A new live reporter can un-hide a fully-withdrawn finding; the last
        # reporter withdrawing hides it. Only counts as a change when the derived value flips.
        nw = _derive_withdrawn(agg)
        if nw != agg.withdrawn:
            agg.withdrawn = nw
            mutated = True

        if mutated:
            delta["updated"] += 1
            changed[f.fingerprint] = None

    delta["changed"] = list(changed)
    return result, delta
