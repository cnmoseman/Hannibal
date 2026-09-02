"""Asset inventory projection: host→port→tech tree, content-hash diff key, changed_since (W6)."""
from __future__ import annotations

import pytest

from src import database, findings_store, inventory
from src.osint.active_funnel import Funnel, Stage
from src.osint.active_funnel.store import save_funnel


@pytest.fixture
def db(tmp_path):
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('e1','t','{}','active','now','now')")
    return "e1"


def _seed_funnel(eid="e1", ports=None, tech=None, cname=None, takeover=None):
    f = Funnel(eid)
    f.seed(["app.acme.com"], [])
    n = f.nodes["app.acme.com"]
    for s in (Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL, Stage.FINGERPRINT):
        n.advance_to(s)
    n.data.update({"scheme": "https", "ip": "1.2.3.4",
                   "ports": ports if ports is not None else [{"port": 443, "scheme": "https"}],
                   "technologies": tech if tech is not None else ["nginx"]})
    if cname:
        n.data["cname"] = cname
    if takeover:
        n.data["takeover"] = takeover
    with database.get_conn() as c:
        save_funnel(f, c)
    return f


def test_rebuild_produces_host_port_tech_tree(db):
    _seed_funnel(ports=[{"port": 443, "scheme": "https"}, {"port": 8080, "scheme": "http"}],
                 tech=["nginx", "php"])
    inventory.rebuild(db)
    tree = inventory.list_inventory(db)
    assert len(tree) == 1
    asset = tree[0]
    assert asset["host"] == "app.acme.com"
    assert asset["ip"] == "1.2.3.4"
    assert asset["ports"] == [443, 8080]
    assert asset["tech"] == ["nginx", "php"]
    assert asset["content_hash"]


def test_findings_appear_in_asset_tree(db):
    f = _seed_funnel()
    f.nodes["app.acme.com"].data["nuclei"] = {"count": 1, "findings": [
        {"name": "X", "severity": "high", "template": "t1"}]}
    with database.get_conn() as c:
        save_funnel(f, c)
    findings_store.collect(db)                         # collect() also rebuilds inventory
    tree = inventory.list_inventory(db)
    assert tree[0]["findings"], "the asset tree should carry the host's active findings"


def test_content_hash_changes_when_a_port_is_added(db):
    _seed_funnel(ports=[{"port": 443, "scheme": "https"}])
    inventory.rebuild(db)
    h1 = inventory.current_hashes(db)["app.acme.com"]
    _seed_funnel(ports=[{"port": 443, "scheme": "https"}, {"port": 22, "scheme": "https"}])
    inventory.rebuild(db)
    h2 = inventory.current_hashes(db)["app.acme.com"]
    assert h1 != h2


def test_content_hash_changes_when_tech_or_cname_changes(db):
    _seed_funnel(tech=["nginx"])
    inventory.rebuild(db)
    base = inventory.current_hashes(db)["app.acme.com"]
    _seed_funnel(tech=["nginx", "wordpress"])
    inventory.rebuild(db)
    assert inventory.current_hashes(db)["app.acme.com"] != base
    _seed_funnel(tech=["nginx", "wordpress"], cname="acme.github.io")
    inventory.rebuild(db)
    assert inventory.current_hashes(db)["app.acme.com"] != base


def test_content_hash_stable_when_nothing_changes(db):
    _seed_funnel()
    inventory.rebuild(db)
    h1 = inventory.current_hashes(db)["app.acme.com"]
    inventory.rebuild(db)
    assert inventory.current_hashes(db)["app.acme.com"] == h1


def test_changed_since_detects_moved_hosts(db):
    _seed_funnel(ports=[{"port": 443, "scheme": "https"}])
    inventory.rebuild(db)
    prior = inventory.current_hashes(db)
    # No change → nothing changed.
    inventory.rebuild(db)
    assert inventory.changed_since(db, prior) == set()
    # Add a port → the host is flagged changed.
    _seed_funnel(ports=[{"port": 443, "scheme": "https"}, {"port": 8443, "scheme": "https"}])
    inventory.rebuild(db)
    assert inventory.changed_since(db, prior) == {"app.acme.com"}


def test_changed_since_treats_new_host_as_changed(db):
    _seed_funnel()
    inventory.rebuild(db)
    # A host absent from the prior snapshot is 'changed' (new).
    assert inventory.changed_since(db, {}) == {"app.acme.com"}
