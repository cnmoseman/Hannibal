"""Tamper-evidence: a clean chain verifies; any edit/reorder/splice fails."""

import dataclasses

from core.audit_chain import (
    AuditEntry, GENESIS_PREV, append, verify_chain,
)


def _build(n=3):
    chain: list[AuditEntry] = []
    for i in range(n):
        append(chain, ts=f"2026-08-10T10:0{i}:00Z", operator_id="alice",
               action="push", payload={"i": i, "findings": [f"fp{i}"]})
    return chain


def test_empty_chain_verifies():
    assert verify_chain([]) is True


def test_clean_chain_verifies_and_links_to_genesis():
    chain = _build(3)
    assert verify_chain(chain) is True
    assert chain[0].prev_hash == GENESIS_PREV
    assert chain[0].seq == 0 and chain[2].seq == 2
    # Each entry links to the previous entry's hash.
    assert chain[1].prev_hash == chain[0].entry_hash
    assert chain[2].prev_hash == chain[1].entry_hash


def test_append_returns_the_new_entry():
    chain: list[AuditEntry] = []
    e = append(chain, ts="t", operator_id="bob", action="push", payload={"x": 1})
    assert e is chain[-1] and e.seq == 0 and e.operator_id == "bob"


def test_tampered_payload_hash_fails():
    chain = _build(3)
    chain[1] = dataclasses.replace(chain[1], payload_hash="deadbeef" * 8)
    assert verify_chain(chain) is False


def test_tampered_action_fails():
    """Editing a committed field without re-signing breaks the entry hash."""
    chain = _build(3)
    chain[1] = dataclasses.replace(chain[1], action="delete")
    assert verify_chain(chain) is False


def test_tampered_operator_fails():
    chain = _build(3)
    chain[2] = dataclasses.replace(chain[2], operator_id="mallory")
    assert verify_chain(chain) is False


def test_reordering_two_entries_fails():
    chain = _build(3)
    chain[1], chain[2] = chain[2], chain[1]
    assert verify_chain(chain) is False


def test_deleting_a_middle_entry_fails():
    chain = _build(3)
    del chain[1]
    assert verify_chain(chain) is False        # seq gap + broken linkage


def test_spliced_forged_entry_fails():
    """A forged entry that self-signs but does not chain to its predecessor."""
    chain = _build(2)
    forged = AuditEntry(seq=2, ts="t", operator_id="mallory", action="push",
                        payload_hash="ab" * 32, prev_hash="cd" * 32,
                        entry_hash="ef" * 32)
    chain.append(forged)
    assert verify_chain(chain) is False


def test_edited_entry_hash_alone_fails():
    chain = _build(2)
    chain[0] = dataclasses.replace(chain[0], entry_hash="00" * 32)
    assert verify_chain(chain) is False


def test_reappending_after_verify_keeps_chain_valid():
    chain = _build(2)
    append(chain, ts="t3", operator_id="alice", action="pull", payload={"n": 9})
    assert verify_chain(chain) is True
