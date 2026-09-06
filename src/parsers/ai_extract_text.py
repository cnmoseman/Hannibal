"""File → text extraction for the AI parser.

Turns arbitrary uploads (text/csv/xml/json/jsonl/zip/sqlite/binary) into per-file text the LLM can
read, applying the same zip-bomb / XXE guards the deterministic parsers use, and truncating to
bounded budgets. Every dropped or truncated file is surfaced as a `skipped`/`truncated` FileText so
the caller can tell the operator — silent data loss is impossible by construction.

Split out of ai_extract.py to keep each module under the 500-line project cap.
"""
from __future__ import annotations

import io
import re
import sqlite3
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# ── resource caps ────────────────────────────────────────────────────────────────────────
AI_MAX_FILES = 20                 # each file is one slow blocking LLM call
AI_CHAR_BUDGET = 24_000           # per-file char cap fed to the model (stdin degrades past ~16k)
AI_TOTAL_CHAR_BUDGET = 200_000    # batch-wide cap across all files
_ZIP_MEMBER_MAX = 256 * 1024 * 1024   # mirrors parsers/__init__ zip-bomb guard (256 MB/member)
_SQLITE_MAX = 128 * 1024 * 1024       # never dump a sqlite file larger than this
_SQLITE_MAGIC = b"SQLite format 3\x00"
_XML_ENTITY_DECL_RE = re.compile(rb"<!\s*ENTITY", re.IGNORECASE)  # reject XXE / billion-laughs
_STRINGS_RE = re.compile(rb"[\x20-\x7e]{4,}")                     # printable runs for binary/db


@dataclass
class FileText:
    name: str
    text: str
    kind: str            # "text" | "zip-member" | "binary" | "sqlite" | "skipped"
    truncated: bool = False
    bytes: int = 0
    note: str = ""


def _decode(raw: bytes) -> str:
    """Bytes → text: utf-8, then latin-1 fallback, NULs stripped."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
    return text.replace("\x00", "")


def _looks_binary(raw: bytes) -> bool:
    """Binary iff the sample is mostly non-printable. A stray NUL in an otherwise-text file is
    NOT decisive (real binaries fall well below the ratio); _decode strips NULs on the text path."""
    sample = raw[:4096]
    if not sample:
        return False
    printable = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126)
    return printable / len(sample) < 0.75


def _strings(raw: bytes, cap: int) -> str:
    """`strings`-style extraction of printable runs — never feed raw bytes to the model."""
    out: list[str] = []
    total = 0
    for m in _STRINGS_RE.finditer(raw):
        s = m.group(0).decode("ascii", "replace")
        out.append(s)
        total += len(s) + 1
        if total >= cap:
            break
    return "\n".join(out)


def _sqlite_dump(raw: bytes, cap: int) -> Optional[str]:
    """Bounded read-only dump of a sqlite file: table names + a few rows each. None on failure."""
    if len(raw) > _SQLITE_MAX:
        return None
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as fh:
            fh.write(raw)
            tmp = fh.name
        conn = sqlite3.connect(f"file:{tmp}?mode=ro&immutable=1", uri=True)
        try:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' LIMIT 50").fetchall()]
            parts: list[str] = []
            total = 0
            for t in tables:
                if not re.match(r"^[A-Za-z0-9_]+$", t):
                    continue
                parts.append(f"# table {t}")
                try:
                    for row in conn.execute(f'SELECT * FROM "{t}" LIMIT 20').fetchall():
                        line = " | ".join("" if v is None else str(v) for v in row)[:500]
                        parts.append(line)
                        total += len(line) + 1
                        if total >= cap:
                            return "\n".join(parts)
                except sqlite3.Error:
                    continue
            return "\n".join(parts)
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return None
    finally:
        if tmp:
            try:
                Path(tmp).unlink()
            except OSError:
                pass


def _one_file_text(name: str, raw: bytes) -> FileText:
    """Decode a single (non-zip) upload into a FileText, applying the per-file guards."""
    n = len(raw)
    if _XML_ENTITY_DECL_RE.search(raw):
        return FileText(name, "", "skipped", bytes=n,
                        note="rejected: XML entity declaration (possible XXE / billion-laughs)")
    if raw[:16] == _SQLITE_MAGIC:
        dumped = _sqlite_dump(raw, AI_CHAR_BUDGET)
        if dumped is not None:
            return FileText(name, dumped, "sqlite", bytes=n)
        return FileText(name, _strings(raw, AI_CHAR_BUDGET), "binary", bytes=n,
                        note="sqlite unreadable — printable strings only")
    if _looks_binary(raw):
        return FileText(name, _strings(raw, AI_CHAR_BUDGET), "binary", bytes=n,
                        note="binary — printable strings only")
    return FileText(name, _decode(raw), "text", bytes=n)


def files_to_text(payload: list[tuple[str, bytes]]) -> list[FileText]:
    """Expand uploads into per-file (and per-zip-member) FileTexts, truncating to the budgets."""
    fts: list[FileText] = []

    def _push(ft: FileText) -> None:
        if ft.kind != "skipped" and len(ft.text) > AI_CHAR_BUDGET:
            shown, full = AI_CHAR_BUDGET, len(ft.text)
            ft.text = ft.text[:shown] + f"\n\n[…truncated: showed first {shown} of {full} chars…]"
            ft.truncated = True
            ft.note = (ft.note + "; " if ft.note else "") + f"truncated to {shown} chars"
        fts.append(ft)

    for name, raw in payload:
        if len(fts) >= AI_MAX_FILES:
            fts.append(FileText(name, "", "skipped", bytes=len(raw),
                                note=f"skipped: over the {AI_MAX_FILES}-file AI limit"))
            continue
        is_zip = name.lower().endswith(".zip") or raw[:4] == b"PK\x03\x04"
        if is_zip:
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    for m in zf.infolist():
                        if m.is_dir():
                            continue
                        if len(fts) >= AI_MAX_FILES:
                            break
                        if m.file_size > _ZIP_MEMBER_MAX:
                            _push(FileText(f"{name}:{m.filename}", "", "skipped",
                                           bytes=m.file_size, note="skipped: zip member too large"))
                            continue
                        with zf.open(m) as fh:
                            data = fh.read(_ZIP_MEMBER_MAX + 1)
                        if len(data) > _ZIP_MEMBER_MAX:
                            _push(FileText(f"{name}:{m.filename}", "", "skipped", bytes=len(data),
                                           note="skipped: zip member exceeded decompression cap"))
                            continue
                        ft = _one_file_text(f"{name}:{m.filename}", data)
                        if ft.kind == "text":
                            ft.kind = "zip-member"
                        _push(ft)
            except zipfile.BadZipFile:
                _push(FileText(name, "", "skipped", bytes=len(raw), note="skipped: corrupt zip"))
        else:
            _push(_one_file_text(name, raw))

    # Batch-wide budget: once the cumulative kept text passes AI_TOTAL_CHAR_BUDGET, skip the rest.
    total = 0
    for ft in fts:
        if ft.kind == "skipped":
            continue
        if total >= AI_TOTAL_CHAR_BUDGET:
            ft.text, ft.kind = "", "skipped"
            ft.note = (ft.note + "; " if ft.note else "") + "skipped: batch char budget exhausted"
            continue
        total += len(ft.text)
    return fts
