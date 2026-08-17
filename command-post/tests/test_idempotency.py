"""Idempotency key stability + replay-is-a-no-op via the ledger."""

from core.fingerprint import Finding
from core.idempotency import idempotency_key, IdempotencyLedger


def _f(fp, op="alice", eng="eng1"):
    return Finding(engagement_id=eng, fingerprint=fp, source="nuclei",
                   severity="high", title="t", asset="a", operator_id=op,
                   last_seen="2026-08-10T10:00:00Z", data={})


def test_key_is_stable_under_batch_reordering():
    batch = [_f("fp1"), _f("fp2"), _f("fp3")]
    shuffled = [_f("fp3"), _f("fp1"), _f("fp2")]
    assert idempotency_key("alice", "eng1", batch) == \
        idempotency_key("alice", "eng1", shuffled)


def test_key_changes_with_content_operator_or_engagement():
    base = idempotency_key("alice", "eng1", [_f("fp1"), _f("fp2")])
    assert base != idempotency_key("alice", "eng1", [_f("fp1")])            # content
    assert base != idempotency_key("bob", "eng1", [_f("fp1"), _f("fp2")])   # operator
    assert base != idempotency_key("alice", "eng2", [_f("fp1"), _f("fp2")]) # engagement


def test_key_is_64_hex_sha256():
    k = idempotency_key("alice", "eng1", [_f("fp1")])
    assert len(k) == 64 and all(c in "0123456789abcdef" for c in k)


def test_empty_batch_has_a_stable_key():
    assert idempotency_key("alice", "eng1", []) == \
        idempotency_key("alice", "eng1", [])


def test_ledger_records_and_reports_result():
    led = IdempotencyLedger()
    key = idempotency_key("alice", "eng1", [_f("fp1")])
    assert led.seen(key) is False
    assert led.result_for(key) is None
    led.record(key, {"new": 1, "updated": 0})
    assert led.seen(key) is True
    assert led.result_for(key) == {"new": 1, "updated": 0}


def test_replayed_batch_is_a_no_op():
    """Simulate the server flow: on replay we serve the stored result and
    never re-apply the merge."""
    led = IdempotencyLedger()
    applied = {"count": 0}

    def push(batch):
        key = idempotency_key("alice", "eng1", batch)
        if led.seen(key):
            return led.result_for(key)          # replay: stored result, no work
        applied["count"] += 1                    # the "expensive" merge
        result = {"delta": {"new": len(batch)}}
        led.record(key, result)
        return result

    batch = [_f("fp1"), _f("fp2")]
    first = push(batch)
    replay = push(list(reversed(batch)))         # same set, reordered
    assert first == replay
    assert applied["count"] == 1                 # merge ran exactly once


def test_record_is_first_writer_wins():
    led = IdempotencyLedger()
    led.record("k", {"v": 1})
    led.record("k", {"v": 2})                    # replay must not clobber
    assert led.result_for("k") == {"v": 1}
