"""Cursor paging over the append-only event log.

The event log is keyed by a monotonic integer ``seq``. A cursor is just an
opaque base64 of the last-seen seq; the next page is everything with a strictly
greater seq. Append-only + monotonic seq means paging is stable: rows already
returned never shift, and a cursor stays valid across new appends.
"""

from __future__ import annotations

import base64
import binascii


def encode_cursor(seq: int) -> str:
    """Opaque cursor for a given seq."""
    return base64.urlsafe_b64encode(str(int(seq)).encode("ascii")).decode("ascii")


def decode_cursor(cur: str | None) -> int:
    """Inverse of ``encode_cursor``; ``None``/empty (start of stream) -> 0.

    Raises ``ValueError`` on a malformed cursor (non-base64 or non-numeric) so a
    client-supplied junk value surfaces as a clean 400, not an unhandled 500.
    """
    if cur is None or cur == "":
        return 0
    try:
        raw = base64.urlsafe_b64decode(cur.encode("ascii")).decode("ascii")
        return int(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"malformed cursor: {cur!r}") from exc


def page(events: list, after: str | None, limit: int) -> tuple[list, str | None]:
    """Return ``(rows, next_cursor)`` for events with seq > decode(after).

    ``events`` is sorted by ``.seq`` ascending internally. ``next_cursor`` is the
    cursor for the last returned row when more rows remain beyond the page, else
    ``None`` (the caller has reached the tail). At an exact-page boundary with
    nothing left over, ``next_cursor`` is ``None``.
    """
    if limit <= 0:
        return [], after
    after_seq = decode_cursor(after)
    ordered = sorted(events, key=lambda e: e.seq)
    remaining = [e for e in ordered if e.seq > after_seq]
    rows = remaining[:limit]
    has_more = len(remaining) > limit
    next_cursor = encode_cursor(rows[-1].seq) if (rows and has_more) else None
    return rows, next_cursor
