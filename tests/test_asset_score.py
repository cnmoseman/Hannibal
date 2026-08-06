"""Attack-surface scorer — bucket capping, totals, explainable breakdown, report score."""
from src.scoring.asset_score import (
    score_asset, report_score, SIGNALS, BUCKET_CAPS, MAX_SCORE, _SIGNAL_INDEX,
)


def test_signal_table_is_well_formed():
    assert MAX_SCORE == 100
    keys = [k for k, *_ in SIGNALS]
    assert len(keys) == len(set(keys)), "duplicate signal keys"
    for _k, bucket, points, _desc in SIGNALS:
        assert bucket in BUCKET_CAPS
        assert points > 0


def test_empty_asset_scores_zero():
    s = score_asset({})
    assert (s.sensitivity, s.exposure, s.hygiene, s.total) == (0, 0, 0, 0)
    assert s.breakdown == []


def test_single_signal_scores_its_points_in_its_bucket():
    s = score_asset({"open_cloud_storage": True})   # exposure +20
    assert s.exposure == 20 and s.sensitivity == 0 and s.hygiene == 0
    assert s.total == 20
    assert s.breakdown[0]["key"] == "open_cloud_storage"
    assert s.breakdown[0]["bucket"] == "exposure"


def test_unknown_and_falsy_signals_ignored():
    s = score_asset({"not_a_real_signal": True, "open_cloud_storage": False, "api": True})
    assert s.total == 6                      # only api (+6) counts
    assert [b["key"] for b in s.breakdown] == ["api"]


def test_bucket_is_capped():
    # Pile on hygiene signals well past the 25 cap.
    piled = {"expired_tls": True, "ssl3": True, "null_anon_ciphers": True,
             "missing_sec_headers": True, "rc4_des_3des": True}  # 20+18+18+12+12 = 80 raw
    s = score_asset(piled)
    assert s.hygiene == BUCKET_CAPS["hygiene"] == 25
    assert s.total == 25


def test_total_sums_capped_buckets_and_maxes_at_100():
    everything = {k: True for k, *_ in SIGNALS}
    s = score_asset(everything)
    assert s.sensitivity == 40 and s.exposure == 35 and s.hygiene == 25
    assert s.total == MAX_SCORE == 100


def test_breakdown_is_explainable_and_worst_first():
    s = score_asset({"api": True, "open_cloud_storage": True, "dmarc_absent": True})
    pts = [b["points"] for b in s.breakdown]
    assert pts == sorted(pts, reverse=True)          # worst-first
    assert {b["key"] for b in s.breakdown} == {"api", "open_cloud_storage", "dmarc_absent"}
    # every breakdown row carries a human-readable reason
    assert all(b["desc"] for b in s.breakdown)


def test_report_score_is_mean_of_top_5():
    assets = [score_asset({}) for _ in range(3)]            # three 0s
    hot = score_asset({k: True for k, *_ in SIGNALS})        # 100
    warm = score_asset({"open_cloud_storage": True})         # 20
    assets += [hot, warm]
    # top-5 totals = [100, 20, 0, 0, 0] → mean 24.0
    assert report_score(assets) == 24.0


def test_report_score_empty_is_zero():
    assert report_score([]) == 0.0
