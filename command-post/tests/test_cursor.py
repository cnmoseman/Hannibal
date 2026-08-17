"""Cursor paging: round-trip, correct pages, stable boundaries."""

from dataclasses import dataclass

from core.cursor import encode_cursor, decode_cursor, page


@dataclass
class Ev:
    seq: int
    kind: str = "push"


def _events(n):
    return [Ev(seq=i) for i in range(1, n + 1)]   # seq 1..n


def test_cursor_round_trip():
    for s in (0, 1, 42, 999999):
        assert decode_cursor(encode_cursor(s)) == s


def test_decode_none_and_empty_is_zero():
    assert decode_cursor(None) == 0
    assert decode_cursor("") == 0


def test_cursor_is_opaque_not_raw_int():
    c = encode_cursor(7)
    assert c != "7"                     # base64-encoded, not the bare number
    assert decode_cursor(c) == 7


def test_first_page_and_next_cursor():
    events = _events(10)
    rows, nxt = page(events, after=None, limit=4)
    assert [e.seq for e in rows] == [1, 2, 3, 4]
    assert nxt == encode_cursor(4)


def test_walk_all_pages_covers_every_event_once():
    events = _events(10)
    seen, cur = [], None
    while True:
        rows, cur = page(events, after=cur, limit=3)
        seen.extend(e.seq for e in rows)
        if cur is None:
            break
    assert seen == list(range(1, 11))    # 1..10, no dupes, no gaps


def test_exact_boundary_yields_no_next_cursor():
    events = _events(6)
    rows, nxt = page(events, after=None, limit=6)
    assert [e.seq for e in rows] == [1, 2, 3, 4, 5, 6]
    assert nxt is None                   # consumed exactly, nothing left over


def test_page_past_the_end_is_empty():
    events = _events(3)
    rows, nxt = page(events, after=encode_cursor(3), limit=5)
    assert rows == [] and nxt is None


def test_paging_is_seq_ordered_even_if_input_unsorted():
    events = [Ev(seq=5), Ev(seq=1), Ev(seq=3), Ev(seq=2), Ev(seq=4)]
    rows, nxt = page(events, after=None, limit=2)
    assert [e.seq for e in rows] == [1, 2]
    assert nxt == encode_cursor(2)


def test_appends_after_a_cursor_are_reachable():
    """Stable across growth: an old cursor still walks into newly appended rows."""
    events = _events(3)
    _, cur = page(events, after=None, limit=3)   # cursor at seq 3, no next yet
    assert cur is None
    events += [Ev(seq=4), Ev(seq=5)]
    rows, nxt = page(events, after=encode_cursor(3), limit=10)
    assert [e.seq for e in rows] == [4, 5] and nxt is None


def test_non_positive_limit_returns_nothing():
    rows, nxt = page(_events(3), after=None, limit=0)
    assert rows == []
