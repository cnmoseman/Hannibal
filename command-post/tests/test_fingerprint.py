"""Cross-operator reconciliation: dedup, union of reporters, freshest-wins."""

from core.fingerprint import (
    Finding, AggFinding, agg_key, merge, compute_fingerprint,
)


def _f(**kw):
    base = dict(
        engagement_id="eng1", fingerprint="fp1", source="nuclei",
        severity="high", title="RCE", asset="10.0.0.5",
        operator_id="alice", last_seen="2026-08-10T10:00:00Z", data={},
    )
    base.update(kw)
    return Finding(**base)


def test_agg_key_is_engagement_and_fingerprint():
    f = _f()
    assert agg_key(f) == ("eng1", "fp1")
    agg = merge({}, [f])[0][("eng1", "fp1")]
    assert agg_key(agg) == ("eng1", "fp1")


def test_compute_fingerprint_deterministic_and_identity_sensitive():
    a = compute_fingerprint("eng1", "nuclei", "10.0.0.5", "CVE-1")
    b = compute_fingerprint("eng1", "nuclei", "10.0.0.5", "CVE-1")
    c = compute_fingerprint("eng1", "nuclei", "10.0.0.6", "CVE-1")
    assert a == b and len(a) == 64
    assert a != c


def test_single_finding_creates_new_row():
    result, delta = merge({}, [_f()])
    assert delta == {"new": 1, "updated": 0, "operators_added": 1,
                     "changed": ["fp1"]}
    agg = result[("eng1", "fp1")]
    assert agg.reported_by == {"alice"}
    assert agg.first_seen == agg.last_seen == "2026-08-10T10:00:00Z"


def test_two_operators_same_fingerprint_collapse_to_one_row():
    """The core cross-operator claim: same fp from alice+bob => ONE aggregate."""
    alice = _f(operator_id="alice", last_seen="2026-08-10T10:00:00Z")
    bob = _f(operator_id="bob", last_seen="2026-08-10T12:00:00Z",
             severity="critical", title="RCE (confirmed)")
    result, delta = merge({}, [alice, bob])

    assert len(result) == 1
    agg = result[("eng1", "fp1")]
    assert agg.reported_by == {"alice", "bob"}          # unioned
    assert agg.last_seen == "2026-08-10T12:00:00Z"       # freshest wins
    assert agg.severity == "critical"                    # from freshest report
    assert agg.title == "RCE (confirmed)"
    assert agg.first_seen == "2026-08-10T10:00:00Z"      # min
    assert delta["new"] == 1 and delta["operators_added"] == 2


def test_freshest_wins_regardless_of_arrival_order():
    older = _f(last_seen="2026-08-10T09:00:00Z", severity="low", title="old")
    newer = _f(last_seen="2026-08-10T15:00:00Z", severity="high", title="new")
    # newer arrives first, older second — order must not change the winner.
    result, _ = merge({}, [newer, older])
    agg = result[("eng1", "fp1")]
    assert agg.severity == "high" and agg.title == "new"
    assert agg.last_seen == "2026-08-10T15:00:00Z"
    assert agg.first_seen == "2026-08-10T09:00:00Z"


def test_stale_report_does_not_overwrite_display_fields():
    result, _ = merge({}, [_f(last_seen="2026-08-10T15:00:00Z", severity="high")])
    result, delta = merge(result, [_f(operator_id="bob",
                                      last_seen="2026-08-10T08:00:00Z",
                                      severity="low", title="stale")])
    agg = result[("eng1", "fp1")]
    assert agg.severity == "high"                # stale did not win
    assert agg.last_seen == "2026-08-10T15:00:00Z"
    assert agg.first_seen == "2026-08-10T08:00:00Z"   # but pushed first_seen back
    assert "bob" in agg.reported_by
    assert delta == {"new": 0, "updated": 1, "operators_added": 1,
                     "changed": ["fp1"]}


def test_different_engagements_never_merge():
    a = _f(engagement_id="eng1")
    b = _f(engagement_id="eng2")
    result, _ = merge({}, [a, b])
    assert len(result) == 2
    assert ("eng1", "fp1") in result and ("eng2", "fp1") in result


def test_merge_does_not_mutate_existing_input_map():
    seed, _ = merge({}, [_f(operator_id="alice")])
    snapshot_reporters = set(seed[("eng1", "fp1")].reported_by)
    snapshot_last = seed[("eng1", "fp1")].last_seen

    merge(seed, [_f(operator_id="bob", last_seen="2026-08-11T00:00:00Z")])

    # The original map handed in must be untouched (copy-on-write).
    assert seed[("eng1", "fp1")].reported_by == snapshot_reporters
    assert seed[("eng1", "fp1")].last_seen == snapshot_last


def test_same_operator_rescan_adds_no_operator():
    result, _ = merge({}, [_f(operator_id="alice",
                              last_seen="2026-08-10T10:00:00Z")])
    result, delta = merge(result, [_f(operator_id="alice",
                                      last_seen="2026-08-10T11:00:00Z",
                                      severity="critical")])
    agg = result[("eng1", "fp1")]
    assert agg.reported_by == {"alice"}
    assert agg.severity == "critical"
    assert delta == {"new": 0, "updated": 1, "operators_added": 0,
                     "changed": ["fp1"]}


def test_identical_re_merge_is_not_an_update_and_changed_is_empty():
    """FINDING #4: a re-push byte-identical to what is already stored (same
    operator, same last_seen, same display fields) must NOT count as updated and
    must report an empty changed set — the aggregate is untouched, so it is not
    "activity". Without this, every idempotent-ish re-collect inflates `updated`
    and (via app.py) emits a duplicate pull event per finding."""
    seed, _ = merge({}, [_f(operator_id="alice", last_seen="2026-08-10T10:00:00Z")])
    # Re-merge the exact same finding: nothing about the stored aggregate changes.
    result, delta = merge(seed, [_f(operator_id="alice",
                                    last_seen="2026-08-10T10:00:00Z")])
    assert delta == {"new": 0, "updated": 0, "operators_added": 0, "changed": []}
    # And the aggregate is genuinely unchanged.
    assert result[("eng1", "fp1")].last_seen == "2026-08-10T10:00:00Z"
    assert result[("eng1", "fp1")].reported_by == {"alice"}


def test_changed_lists_new_and_updated_fingerprints():
    """merge reports a fingerprint in `changed` for a real new OR updated finding:
    a brand-new fp (created) and an existing fp that a fresher report mutates both
    appear; app.py uses exactly this set to decide which findings get an event row."""
    # New finding => appears in changed.
    seed, delta_new = merge({}, [_f(fingerprint="fp1")])
    assert delta_new["changed"] == ["fp1"]

    # A genuinely updating report on an existing fp (newer last_seen + new operator)
    # AND an untouched fp in the same batch => only the changed one is reported.
    result, delta = merge(seed, [
        _f(fingerprint="fp1", operator_id="bob",
           last_seen="2026-08-10T12:00:00Z", severity="critical"),
        _f(fingerprint="fp1", operator_id="bob",  # duplicate fp in-batch => deduped
           last_seen="2026-08-10T12:00:00Z", severity="critical"),
    ])
    assert delta["new"] == 0 and delta["updated"] == 1
    assert delta["changed"] == ["fp1"]  # deduped, listed once
    assert result[("eng1", "fp1")].reported_by == {"alice", "bob"}
    assert result[("eng1", "fp1")].severity == "critical"


def test_data_refreshes_on_change_without_newer_last_seen():
    # Host-level enrichment (e.g. an operator-added CVE folded into data.host) changes the data
    # but NOT the carrier finding's last_seen. It must still propagate; identical data is a no-op.
    LS = "2026-08-10T10:00:00Z"
    first = _f(last_seen=LS, data={"host": {"shodan": {"vulns": ["CVE-2017-5638"]}}})
    result, _ = merge({}, [first])
    updated = _f(last_seen=LS,
                 data={"host": {"shodan": {"vulns": ["CVE-2017-5638", "CVE-2099-1"]}}})
    result, delta = merge(result, [updated])
    assert delta["updated"] == 1 and "fp1" in delta["changed"]
    assert "CVE-2099-1" in result[("eng1", "fp1")].data["host"]["shodan"]["vulns"]
    result, delta2 = merge(result, [updated])              # byte-identical re-push
    assert delta2["updated"] == 0 and delta2["changed"] == []


def test_strictly_older_push_never_overwrites_data():
    # A stale operator (older last_seen) must NOT overwrite fresher stored data.
    fresh = _f(last_seen="2026-08-10T12:00:00Z", data={"host": {"os": "Linux 6"}})
    result, _ = merge({}, [fresh])
    stale = _f(last_seen="2026-08-10T09:00:00Z", data={"host": {"os": "Windows"}})
    result, _ = merge(result, [stale])
    assert result[("eng1", "fp1")].data["host"]["os"] == "Linux 6"


def test_equal_timestamp_multi_operator_converges_not_flap():
    # Two operators push the same fingerprint with DIFFERENT data + equal last_seen. The merge must
    # CONVERGE and never flap A<->B (updated=1) on every reconcile. At a timestamp TIE the current
    # data OWNER holds it (here alice, the first writer); a co-reporter cannot seize it, so it is
    # stable regardless of who re-pushes. Ownership only transfers on a strictly-newer scan.
    LS = "2026-08-10T10:00:00Z"
    a = _f(operator_id="alice", last_seen=LS, data={"host": {"os": "A"}})
    b = _f(operator_id="bob",   last_seen=LS, data={"host": {"os": "B"}})
    result, _ = merge({}, [a])                          # alice owns the data
    result, d0 = merge(result, [b])                     # bob joins reported_by but (tie, not owner)
    assert d0["operators_added"] == 1                   # bob IS a co-reporter
    assert result[("eng1", "fp1")].data["host"]["os"] == "A"   # ...yet cannot overwrite the data
    result, d1 = merge(result, [a])                     # owner re-push identical -> full no-op
    assert d1["updated"] == 0
    result, d2 = merge(result, [b])                     # bob again -> still blocked, no flap
    assert d2["updated"] == 0
    assert result[("eng1", "fp1")].data["host"]["os"] == "A"


def test_data_owner_can_revert_even_with_greater_id_coreporter():
    # THE multi-operator fix: an operator who owns a host's data can edit/revert it at a timestamp
    # tie EVEN when a greater-operator-id co-reporter exists — the old "greatest id wins" tiebreak
    # masked a non-greatest operator's own edit. bob co-reports (tie, greater id) but cannot seize
    # or wipe alice's data; alice then reverts her own CVE edit and it MUST propagate.
    LS = "2026-08-10T10:00:00Z"
    result, _ = merge({}, [_f(operator_id="alice", last_seen=LS,
                              data={"host": {"cves": ["CVE-1"]}})])         # alice owns it
    result, dcov = merge(result, [_f(operator_id="bob", last_seen=LS,
                                     data={"host": {"cves": ["CVE-1"], "os": "Linux"}})])
    assert "bob" in result[("eng1", "fp1")].reported_by                    # bob IS a co-reporter
    assert "os" not in result[("eng1", "fp1")].data["host"]                # ...but can't seize/wipe
    result, drev = merge(result, [_f(operator_id="alice", last_seen=LS,
                                     data={"host": {"cves": []}})])         # alice reverts her edit
    assert drev["updated"] == 1
    assert result[("eng1", "fp1")].data["host"]["cves"] == []


def test_strictly_newer_scan_transfers_data_ownership():
    # Ownership is not permanent: a strictly-NEWER scan by another operator wins (freshest-wins) and
    # becomes the new owner, so genuine progress is never blocked by the owner rule.
    result, _ = merge({}, [_f(operator_id="alice", last_seen="2026-08-10T10:00:00Z",
                              data={"host": {"os": "A"}})])
    result, d = merge(result, [_f(operator_id="bob", last_seen="2026-08-10T12:00:00Z",
                                  data={"host": {"os": "B"}})])             # newer -> wins
    assert d["updated"] == 1 and result[("eng1", "fp1")].data["host"]["os"] == "B"
    # alice (now older, non-owner) can no longer change it
    result, d2 = merge(result, [_f(operator_id="alice", last_seen="2026-08-10T10:00:00Z",
                                   data={"host": {"os": "A"}})])
    assert d2["updated"] == 0 and result[("eng1", "fp1")].data["host"]["os"] == "B"


def test_newer_push_with_identical_data_transfers_ownership():
    # Ownership follows FRESHNESS, not just a data change: a strictly-newer scan carrying IDENTICAL
    # data still becomes the owner, so the freshest scanner can then edit at a later same-instant
    # tie. (Regression guard for F1: previously ownership moved only on a data change, stranding the
    # fresh scanner behind the stale owner.)
    LS1, LS2 = "2026-08-10T10:00:00Z", "2026-08-10T11:00:00Z"
    result, _ = merge({}, [_f(operator_id="alice", last_seen=LS1, data={"host": {"os": "Linux"}})])
    result, _ = merge(result, [_f(operator_id="bob", last_seen=LS2,
                                  data={"host": {"os": "Linux"}})])          # newer, identical data
    assert result[("eng1", "fp1")].data_operator == "bob"                    # ownership followed freshness
    result, d = merge(result, [_f(operator_id="bob", last_seen=LS2,
                                  data={"host": {"os": "Linux", "cve": "X"}})])  # bob edits at a tie
    assert d["updated"] == 1 and result[("eng1", "fp1")].data["host"]["cve"] == "X"


def test_merge_over_subset_equals_merge_over_full():
    # ITEM 8 correctness anchor: merge is BATCH-LOCAL — it clones `existing` and only ever
    # reads/writes keys present in `incoming`. So merging a batch over the FULL map and over the
    # batch-scoped SUBSET of that map yields an IDENTICAL delta and identical AggFinding values for
    # every changed key. This is what lets the push handler scope the read to the batch keys.
    def _agg(fp, sev="high", op="alice", ls="2026-01-01T00:00:00+00:00"):
        return AggFinding(engagement_id="e", fingerprint=fp, source="s", severity=sev,
                          title="t", asset="a", reported_by={op}, first_seen=ls, last_seen=ls,
                          data={}, data_operator=op)
    full = {("e", "fp1"): _agg("fp1"), ("e", "fp2"): _agg("fp2"),
            ("e", "other1"): _agg("other1"), ("e", "other2"): _agg("other2")}
    batch = [
        _f(engagement_id="e", fingerprint="fp1", severity="critical", title="t2",
           operator_id="bob", last_seen="2026-02-01T00:00:00+00:00"),         # mutates fp1
        _f(engagement_id="e", fingerprint="fp3", severity="low", title="new",
           operator_id="bob", last_seen="2026-02-01T00:00:00+00:00"),         # new fp3
    ]
    batch_keys = {agg_key(f) for f in batch}
    subset = {k: v for k, v in full.items() if k in batch_keys}
    full_map, full_delta = merge(full, batch)
    sub_map, sub_delta = merge(subset, batch)
    assert full_delta == sub_delta
    for fp in full_delta["changed"]:
        assert full_map[("e", fp)] == sub_map[("e", fp)]
    # the unrelated rows are untouched output — absent from the subset result, unchanged in the full
    assert full_map[("e", "other1")] == full[("e", "other1")]
