"""Slice 2 — funnel persistence round-trips through SQLite."""
from __future__ import annotations

import sqlite3

import pytest

from src.database import SCHEMA
from src.osint.active_funnel import Funnel, NodeType, Stage
from src.osint.active_funnel.store import load_funnel, save_funnel


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    # engagements row first (FK target), then the funnel tables from the real schema.
    c.executescript(SCHEMA)
    c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
              "VALUES ('e1','t','{}','active','now','now')")
    yield c
    c.close()


def test_save_load_roundtrip_preserves_state(conn):
    f = Funnel("e1", stealth_profile="sneaky", score_threshold=75.0)
    f.seed(["www.acme.com", "dead.acme.com"], ["1.2.3.4"])
    f.nodes["www.acme.com"].advance_to(Stage.LIVENESS)
    f.nodes["www.acme.com"].data["title"] = "Home"
    f.nodes["www.acme.com"].selected = True
    f.nodes["dead.acme.com"].eliminate(Stage.RESOLVE, "no DNS resolution")
    save_funnel(f, conn=conn)

    g = load_funnel("e1", conn=conn)
    assert g.stealth_profile == "sneaky" and g.score_threshold == 75.0
    assert set(g.nodes) == {"www.acme.com", "dead.acme.com", "1.2.3.4"}
    www = g.nodes["www.acme.com"]
    assert www.stage == Stage.LIVENESS and www.selected and www.data["title"] == "Home"
    dead = g.nodes["dead.acme.com"]
    assert not dead.alive and dead.eliminated_stage == Stage.RESOLVE
    assert g.nodes["1.2.3.4"].ntype == NodeType.IP


def test_save_is_idempotent_upsert(conn):
    f = Funnel("e1")
    f.seed(["a.acme.com"], [])
    save_funnel(f, conn=conn)
    f.nodes["a.acme.com"].advance_to(Stage.RESOLVE)
    save_funnel(f, conn=conn)   # second save updates, not duplicates
    n = conn.execute("SELECT COUNT(*) c FROM active_funnel_nodes WHERE engagement_id='e1'").fetchone()
    assert n["c"] == 1
    assert load_funnel("e1", conn=conn).nodes["a.acme.com"].stage == Stage.RESOLVE


def test_load_empty_returns_default_funnel(conn):
    g = load_funnel("nope", conn=conn)
    assert g.nodes == {} and g.stealth_profile == "polite"
