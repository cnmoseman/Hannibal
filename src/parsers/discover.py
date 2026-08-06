"""Lee Baird's Discover emits people-OSINT lists (emails.txt) that don't belong in
the parser's host/target-ranking model — they belong in the OSINT findings store.

This module recognizes an email list and extracts it, so the upload route can route
it to `osint_findings` (source='discover', finding_type='email') instead of dropping
it as "unrecognized".

Names lists (names.txt) are deliberately NOT handled: a "First Last" line is
indistinguishable from prose, and the parser framework detects by content — never
filename — so auto-sniffing a name list would either be unsafe or require trusting
the filename. Emails have a strict shape, so they are safe to recognize.

The detectors/extractor are pure; `store_discover_emails` does a local DB import
(the same pattern integrations/pentesttools.store_osint_findings uses) so importing
this module stays cheap and the pure helpers unit-test in isolation.
"""
from __future__ import annotations

import json
import re

# Strict: local@host.tld, exactly one @, no whitespace, a real-looking TLD. Keeps a
# prose .txt from being mistaken for an email list.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,63}$", re.IGNORECASE)


def is_email_list(raw: bytes, min_lines: int = 3) -> bool:
    """True when the payload is a plain-text list of email addresses (one per line):
    at least `min_lines` valid emails and every non-comment line is a valid email."""
    hits = 0
    total = 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        total += 1
        if _EMAIL_RE.match(s):
            hits += 1
        if total > 30:
            break
    return hits >= min_lines and hits == total


def parse_emails(raw: bytes) -> list[str]:
    """Ordered, de-duplicated, lower-cased emails from an email list."""
    out: list[str] = []
    seen: set[str] = set()
    for line in raw.decode("utf-8", errors="replace").splitlines():
        s = line.strip().lower()
        if not s or s.startswith("#") or not _EMAIL_RE.match(s):
            continue
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def store_discover_emails(engagement_id: str, emails: list[str]) -> int:
    """Persist Discover emails into osint_findings (source='discover', finding_type=
    'email') so they surface in the OSINT tab/report. De-duped by (engagement, source,
    title); returns the count of NEW rows written."""
    from datetime import datetime, timezone

    from src.database import get_conn

    if not emails:
        return 0
    now = datetime.now(timezone.utc).isoformat()
    stored = 0
    with get_conn() as conn:
        existing = {
            r[0] for r in conn.execute(
                "SELECT title FROM osint_findings WHERE engagement_id=? AND source=?",
                (engagement_id, "discover"),
            ).fetchall()
        }
        for e in emails:
            if e in existing:
                continue
            domain = e.split("@", 1)[1] if "@" in e else ""
            data = {"email": e, "target": domain, "source_tool": "discover"}
            conn.execute(
                "INSERT INTO osint_findings "
                "(engagement_id, source, finding_type, title, data_json, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (engagement_id, "discover", "email", e, json.dumps(data), now),
            )
            existing.add(e)
            stored += 1
    return stored
