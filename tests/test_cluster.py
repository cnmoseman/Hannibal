"""Host-identity de-duplication — clustering key, grouping, and funnel stamping."""
from __future__ import annotations

from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.cluster import apply_clusters, cluster_key, compute_clusters


def test_cluster_key_prefers_favicon_then_ip_title():
    assert cluster_key({"favicon_hash": "-12", "ip": "1.1.1.1"}) == "fav:-12|1.1.1.1"
    assert cluster_key({"favicon_hash": "-12"}) == "fav:-12"
    assert cluster_key({"ip": "1.1.1.1", "title": "Acme  Home"}) == "it:1.1.1.1|acme home"
    assert cluster_key({"ip": "1.1.1.1"}) is None          # not enough signal
    assert cluster_key({}) is None


def _f(*specs):
    """specs: (value, data-dict). Build a funnel with alive nodes past FINGERPRINT."""
    f = Funnel("e")
    f.seed([s[0] for s in specs], [])
    for value, data in specs:
        n = f.nodes[value]
        for st in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
            n.advance_to(st)
        n.data.update(data)
    return f


def test_compute_clusters_groups_and_omits_singletons():
    f = _f(
        ("a.acme.com", {"favicon_hash": "h1", "ip": "1.1.1.1"}),
        ("b.acme.com", {"favicon_hash": "h1", "ip": "1.1.1.1"}),   # dup of a (same app)
        ("c.acme.com", {"favicon_hash": "h2", "ip": "1.1.1.1"}),   # different app → singleton
    )
    clusters = compute_clusters(f.alive_nodes())
    assert clusters == {"a.acme.com": ["a.acme.com", "b.acme.com"]}   # c omitted (singleton)


def test_apply_clusters_stamps_rep_and_duplicates_and_is_rerunnable():
    f = _f(
        ("a.acme.com", {"favicon_hash": "h1", "ip": "1.1.1.1"}),
        ("b.acme.com", {"favicon_hash": "h1", "ip": "1.1.1.1"}),
        ("c.acme.com", {"favicon_hash": "h2", "ip": "1.1.1.1"}),
    )
    folded = apply_clusters(f)
    assert folded == 1
    assert f.nodes["a.acme.com"].data["cluster_size"] == 2       # representative
    assert f.nodes["b.acme.com"].data["duplicate_of"] == "a.acme.com"
    assert "duplicate_of" not in f.nodes["a.acme.com"].data
    assert "cluster_size" not in f.nodes["c.acme.com"].data      # singleton untouched

    # Re-running clears prior stamps: if b's favicon changes it's no longer a duplicate.
    f.nodes["b.acme.com"].data["favicon_hash"] = "h9"
    assert apply_clusters(f) == 0
    assert "duplicate_of" not in f.nodes["b.acme.com"].data
    assert "cluster_size" not in f.nodes["a.acme.com"].data
