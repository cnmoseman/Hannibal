"""Regression: the ASN-writer <-> engagement-editor scope-write race (GAP3).

active_funnel.apply_scope_candidates grows scope_json's in-scope "cidrs" under BEGIN
IMMEDIATE + re-read + union-merge. The engagement PATCH handler used to read scope_json,
then `scope_data.update(client.scope)` — a wholesale REPLACE from the client's (possibly
stale) full array — and write it back WITHOUT a serializing transaction, so a CIDR the ASN
path appended concurrently was silently dropped the moment an editor saved a stale form.

The fix is OPTIMISTIC CONCURRENCY (not union-merge, which would have broken the editor's
ability to REMOVE a scope entry): update_engagement runs under BEGIN IMMEDIATE, re-reads the
row, and if the client supplied the `expected_updated_at` it loaded and the row has since
moved, rejects the save with HTTP 409. So a concurrently-added CIDR is preserved (the stale
save never lands and the client reloads), while a normal edit against the current version can
still add AND remove entries. A caller that omits the token keeps last-writer-wins (the
append-only quick-add path relies on that).
"""
from __future__ import annotations

import asyncio
import json
import threading

import pytest
from fastapi import HTTPException

from src import database
from src.api.models import ScopeModel, UpdateEngagementRequest
from src.api.routes import active_funnel
from src.api.routes.active_funnel import ScopeCandidatesRequest
from src.api.routes.engagement import update_engagement

A = "10.0.0.0/24"   # already in scope at create time
B = "10.0.1.0/24"   # added concurrently by the ASN writer, must NOT be dropped
C = "10.0.2.0/24"   # a second seeded CIDR, used to prove the editor can still REMOVE


def _seed(tmp_path, cidrs, updated_at="now"):
    """Fresh on-disk DB (get_conn uses the module-global path) seeded with the given cidrs."""
    database.init_db(str(tmp_path / "t.db"))
    with database.get_conn() as c:
        c.execute(
            "INSERT INTO engagements (id, name, scope_json, status, created_at, updated_at) "
            "VALUES ('e1','E',?,'active','now',?)",
            (json.dumps({"cidrs": list(cidrs), "ips": [], "domains": []}), updated_at),
        )


def _scope():
    with database.get_conn() as c:
        row = c.execute("SELECT scope_json, updated_at FROM engagements WHERE id='e1'").fetchone()
    d = json.loads(row["scope_json"])
    return d["cidrs"], row["updated_at"]


def test_stale_editor_patch_is_rejected_and_keeps_asn_added_cidr(tmp_path):
    """ASN adds B (advancing updated_at away from the seed 'now'); a STALE editor PATCH that
    still carries expected_updated_at='now' and only [A] is REJECTED 409, so B survives."""
    _seed(tmp_path, [A])
    asyncio.run(active_funnel.apply_scope_candidates("e1", ScopeCandidatesRequest(add=[B])))
    cidrs, moved_ts = _scope()
    assert set(cidrs) == {A, B}
    assert moved_ts != "now"   # the ASN write advanced updated_at

    with pytest.raises(HTTPException) as exc:
        update_engagement("e1", UpdateEngagementRequest(
            scope=ScopeModel(cidrs=[A]), expected_updated_at="now"))
    assert exc.value.status_code == 409

    cidrs, _ = _scope()
    assert set(cidrs) == {A, B}, "stale editor PATCH was not rejected — ASN-added CIDR was dropped"


def test_current_version_editor_can_still_remove_an_entry(tmp_path):
    """The fix must NOT break removal: an editor saving against the CURRENT version can delete a
    scope entry (replace semantics), unlike the rejected union-merge approach."""
    _seed(tmp_path, [A, C])          # updated_at == 'now'
    result = update_engagement("e1", UpdateEngagementRequest(
        scope=ScopeModel(cidrs=[A]), expected_updated_at="now"))
    assert set(result.scope["cidrs"]) == {A}   # C removed
    cidrs, _ = _scope()
    assert set(cidrs) == {A}


def test_no_version_token_is_last_writer_wins(tmp_path):
    """Back-compat: a caller that omits expected_updated_at (e.g. the append-only quick add-to-
    scope) keeps replace/last-writer-wins — no 409, the sent array is written as-is."""
    _seed(tmp_path, [A])
    asyncio.run(active_funnel.apply_scope_candidates("e1", ScopeCandidatesRequest(add=[B])))
    update_engagement("e1", UpdateEngagementRequest(scope=ScopeModel(cidrs=[A])))  # no token
    cidrs, _ = _scope()
    assert set(cidrs) == {A}   # last-writer-wins: the tokenless save replaced


def test_concurrent_asn_and_versioned_editor_never_lose_b(tmp_path):
    """True interleaved race with a versioned editor. Whichever order commits, B ends present:
    ASN-first -> editor's expected 'now' is stale -> 409 -> [A,B]; editor-first -> editor writes
    [A], then the ASN union-merge re-adds B -> [A,B]."""
    _seed(tmp_path, [A])
    start = threading.Barrier(2)
    errors: list[BaseException] = []

    def asn_writer():
        try:
            start.wait()
            asyncio.run(active_funnel.apply_scope_candidates("e1", ScopeCandidatesRequest(add=[B])))
        except BaseException as e:  # noqa: BLE001 - surface into the assertion
            errors.append(e)

    def editor():
        try:
            start.wait()
            update_engagement("e1", UpdateEngagementRequest(
                scope=ScopeModel(cidrs=[A]), expected_updated_at="now"))
        except HTTPException as e:
            if e.status_code != 409:            # a 409 is the expected stale-loser outcome
                errors.append(e)
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    t1, t2 = threading.Thread(target=asn_writer), threading.Thread(target=editor)
    t1.start(); t2.start(); t1.join(); t2.join()

    assert not errors, f"unexpected errors during the race: {errors}"
    cidrs, _ = _scope()
    assert B in cidrs, "the ASN-added CIDR was lost in the concurrent race"
