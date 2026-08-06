"""First-run bootstrap: a fresh (empty) DB gets exactly one populated Cannae demo engagement,
and the bootstrap is a strict no-op once any engagement already exists."""
from __future__ import annotations

import pytest

from src import database
from scripts.seed_demo_engagements import ensure_first_run_demo, CANNAE


def _init(tmp_path, monkeypatch):
    # The seed writes memory/screenshots under ./data relative to CWD — isolate to tmp_path.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data" / "engagements").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "screenshots").mkdir(parents=True, exist_ok=True)
    database.init_db(str(tmp_path / "t.db"))


def test_first_run_seeds_only_cannae(tmp_path, monkeypatch):
    _init(tmp_path, monkeypatch)

    assert ensure_first_run_demo() is True

    with database.get_conn() as c:
        engs = c.execute("SELECT id FROM engagements").fetchall()
        assert [e[0] for e in engs] == [CANNAE]        # exactly one, and it's Cannae
        nodes = c.execute("SELECT COUNT(*) FROM active_funnel_nodes WHERE engagement_id=?", (CANNAE,)).fetchone()[0]
        finds = c.execute("SELECT COUNT(*) FROM findings WHERE engagement_id=?", (CANNAE,)).fetchone()[0]
        promo = c.execute("SELECT COUNT(*) FROM findings WHERE engagement_id=? AND promoted=1", (CANNAE,)).fetchone()[0]
        osint = c.execute("SELECT COUNT(*) FROM osint_findings WHERE engagement_id=?", (CANNAE,)).fetchone()[0]
    assert nodes > 0, "funnel should be populated"
    assert finds > 0 and promo > 0, "findings should be present and some promoted to reports"
    assert osint > 0, "passive OSINT findings should be present"

    # Idempotent: a second call is a no-op (an engagement now exists) and does not duplicate.
    assert ensure_first_run_demo() is False
    with database.get_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM engagements").fetchone()[0] == 1


def test_first_run_noop_when_engagement_exists(tmp_path, monkeypatch):
    _init(tmp_path, monkeypatch)
    with database.get_conn() as c:
        c.execute("INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
                  "VALUES ('real','Real','{}','active','now','now')")

    assert ensure_first_run_demo() is False           # never seeds over a real operator's data
    with database.get_conn() as c:
        ids = [r[0] for r in c.execute("SELECT id FROM engagements").fetchall()]
    assert ids == ['real'] and CANNAE not in ids


def test_seeded_fuzz_shots_match_endpoint_shape(tmp_path, monkeypatch):
    """Demo seed's `fuzz_shots` must read exactly like a real /screenshot-hits capture: a PNG on
    disk per record, and URLs identical to what the endpoint would compute via fuzz_hit_urls."""
    pytest.importorskip("PIL")                        # placeholder shots need Pillow; skip if absent
    _init(tmp_path, monkeypatch)
    from scripts.seed_demo_engagements import build_cannae, _synth_scans, _add_screenshots
    from src.osint.active_funnel.scan_enrich import fuzz_hit_urls

    fn = build_cannae()
    _synth_scans(list(fn.nodes.values()))             # sets the {path,status} fuzz/ferox shape
    _add_screenshots(CANNAE, fn)                       # renders host + fuzz_shots placeholders

    shot_dir = tmp_path / "data" / "screenshots" / CANNAE
    seeded = 0
    for n in fn.nodes.values():
        shots = n.data.get("fuzz_shots") or []
        if not shots:
            continue
        seeded += 1
        assert n.selected, "only selected hosts get discovered-page shots"
        for s in shots:
            assert {"file", "url", "tool", "status"} <= s.keys()
            assert s["tool"] in ("ffuf", "feroxbuster")
            assert (shot_dir / s["file"]).is_file(), "each shot points at a real PNG"
        # Every seeded URL is one the endpoint would itself produce for that tool.
        for tool in ("ffuf", "feroxbuster"):
            codes = {s["status"] for s in shots if s["tool"] == tool}
            if not codes:
                continue
            endpoint_urls = set(fuzz_hit_urls(n.value, n.data, tool, codes))
            seeded_urls = {s["url"] for s in shots if s["tool"] == tool}
            assert seeded_urls <= endpoint_urls
    assert seeded > 0, "at least one selected host should carry seeded discovered-page shots"
