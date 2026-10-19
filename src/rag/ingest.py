"""Slice 1 — normalize an engagement's intel into retrievable Chunks.

Six sources, unified into one flat chunk shape the later slices embed + retrieve:
  - OSINT scan findings   (osint_findings DB table, one chunk per finding)
  - OSINT scan runs        (osint_runs DB table, per-run findings_json events)
  - executed commands     (audit_log DB table, command + windowed output)
  - curated findings      (findings DB table)
  - Active funnel nodes    (active_funnel_nodes DB table — stage/status/ports/tech/CVEs per host)
  - engagement files      (data/engagements/<id>/: parser_context.md + raw uploads)

Pure ingestion — no embeddings here. Everything is best-effort and defensive: a
malformed finding or an unreadable file is skipped, never fatal, because this runs
over whatever an engagement happens to have gathered.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Optional

from src.database import EXCLUDE_RECON_REPORT_MODES_SQL
from src.database import Error as _DB_ERR   # union of stdlib + sqlcipher3 DB errors (see src.database)

from src.rag.sanitize import sanitize_ingested

log = logging.getLogger(__name__)

_ENGAGEMENTS_BASE = "./data/engagements"

# Candidate keys we treat as "the host this fact is about" when flattening a finding.
_HOST_KEYS = ("host", "hostname", "target", "domain", "ip", "address", "url")


@dataclass(frozen=True)
class Chunk:
    """One retrievable unit of engagement intelligence.

    `ref` is provenance (DB row id or file path) — unused in slice 1 retrieval but
    kept so slice 3 can do incremental, dedup-aware re-indexing.
    """
    engagement_id: str
    source: str   # osint | command | finding | parser | file
    host: str     # best-effort host/target this chunk is about, or ""
    kind: str     # finding_type / "command" / severity / "parser" / filename
    text: str     # the searchable text
    ref: str = ""


# ── helpers ──────────────────────────────────────────────────────────────────

def _window(text: str, size: int = 1200, overlap: int = 150,
            max_windows: int = 8) -> list[str]:
    """Split long text into overlapping windows (bounded). Short text → one window."""
    text = (text or "").strip()
    if not text:
        return []
    if len(text) <= size:
        return [text]
    out: list[str] = []
    step = max(1, size - overlap)
    start = 0
    while start < len(text) and len(out) < max_windows:
        out.append(text[start:start + size])
        start += step
    return out


def _flatten_json(obj: Any, prefix: str = "", depth: int = 0,
                  lines: Optional[list[str]] = None, max_lines: int = 200) -> list[str]:
    """Flatten a parsed finding into readable 'key: value' lines (bounded depth/size)."""
    if lines is None:
        lines = []
    if depth > 4 or len(lines) >= max_lines:
        return lines
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                _flatten_json(v, f"{prefix}{k}.", depth + 1, lines, max_lines)
            else:
                lines.append(f"{prefix}{k}: {v}")
            if len(lines) >= max_lines:
                break
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            if isinstance(v, (dict, list)):
                _flatten_json(v, f"{prefix}{i}.", depth + 1, lines, max_lines)
            else:
                lines.append(f"{prefix}{i}: {v}")
            if len(lines) >= max_lines:
                break
    else:
        lines.append(f"{prefix}{obj}".rstrip("."))
    return lines


def _host_from(data: Any) -> str:
    """Best-effort host/target from a finding's data dict."""
    if isinstance(data, dict):
        for k in _HOST_KEYS:
            v = data.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip().lower()
    return ""


def _visual_summary(data: Any) -> str:
    """A labeled, human-readable line of the Visual/Fingerprint evidence on a funnel node, so a
    semantic query ("what did we see on host X", "which hosts have screenshots", "what tech did the
    browser detect") retrieves it. The raw flattened body buries a screenshot as a bare filename
    that carries no meaning and can truncate out of a rich node (past `_flatten_json`'s line cap),
    so this promotes the evidence into the header. Metadata only — never reads image bytes. Returns
    "" when the node has no visual evidence (e.g. eliminated before Visual)."""
    if not isinstance(data, dict):
        return ""
    parts: list[str] = []
    ports = data.get("ports") if isinstance(data.get("ports"), list) else []
    port_shots = [p for p in ports if isinstance(p, dict) and p.get("screenshot")]
    if data.get("screenshot") or port_shots:
        parts.append("screenshot captured")
    title = data.get("title")
    if isinstance(title, str) and title.strip():
        parts.append(f"title: {title.strip()}")
    server = data.get("server")
    if isinstance(server, str) and server.strip():
        parts.append(f"server: {server.strip()}")
    techs = data.get("technologies")
    if isinstance(techs, list):
        techs = [str(t).strip() for t in techs if str(t).strip()]
        if techs:
            parts.append("detected tech: " + ", ".join(techs))
    if not parts:
        return ""
    line = "visual: " + "; ".join(parts)
    # A host answering on several web ports, each with its own shot — note it so questions about a
    # host's multiple pages/ports surface the node, not just the primary screenshot.
    if len(port_shots) > 1:
        pl = ", ".join(str(p.get("port")) for p in port_shots if p.get("port"))
        line += f"\nvisual: {len(port_shots)} responding ports with screenshots ({pl})"
    return line


def _loads(blob: Any) -> Any:
    if isinstance(blob, (dict, list)):
        return blob
    try:
        return json.loads(blob) if blob else {}
    except (ValueError, TypeError):
        return {}


# ── per-source ingestion ─────────────────────────────────────────────────────

def chunks_from_osint_findings(conn: sqlite3.Connection, engagement_id: str) -> list[Chunk]:
    """One chunk per OSINT scan finding (osint_findings)."""
    out: list[Chunk] = []
    rows = conn.execute(
        "SELECT id, source, finding_type, title, data_json FROM osint_findings "
        "WHERE engagement_id=? ORDER BY id", (engagement_id,),
    ).fetchall()
    for r in rows:
        data = _loads(r["data_json"])
        body = "\n".join(_flatten_json(data))
        ftype = r["finding_type"] or "finding"
        title = r["title"] or ftype
        text = f"[{r['source']}/{ftype}] {title}"
        if body:
            text += "\n" + body
        out.append(Chunk(
            engagement_id=engagement_id, source="osint", host=_host_from(data),
            kind=ftype, text=text, ref=f"osint_findings:{r['id']}",
        ))
    return out


def chunks_from_osint_runs(conn: sqlite3.Connection, engagement_id: str) -> list[Chunk]:
    """Per-check OSINT scan findings from osint_runs.findings_json — the rich detail
    (subdomains, ports, emails, nuclei hits, etc.) that never lands in osint_findings
    (which only holds aggregated asset scores + manual findings). One chunk per finding
    event with a data payload."""
    out: list[Chunk] = []
    rows = conn.execute(
        # Exclude recon-only modes (attribution): the RAG index holds scan findings ({check,data}),
        # not the recon engine's phase events, whose shape the per-finding chunker can't parse.
        "SELECT id, target, findings_json FROM osint_runs "
        f"WHERE engagement_id=? AND findings_json IS NOT NULL{EXCLUDE_RECON_REPORT_MODES_SQL} "
        "ORDER BY id", (engagement_id,),
    ).fetchall()
    for r in rows:
        events = _loads(r["findings_json"])
        if not isinstance(events, list):
            continue
        run_target = (r["target"] or "").strip().lower()
        for i, ev in enumerate(events):
            if not isinstance(ev, dict):
                continue
            data = ev.get("data")
            if not isinstance(data, dict) or not data:
                continue
            check = ev.get("check") or ev.get("source") or "finding"
            body = "\n".join(_flatten_json(data))
            if not body:
                continue
            out.append(Chunk(
                engagement_id=engagement_id, source="osint",
                host=_host_from(data) or run_target, kind=str(check),
                text=f"[scan/{check}]\n{body}", ref=f"osint_run:{r['id']}#{i}",
            ))
    return out


def chunks_from_audit_log(conn: sqlite3.Connection, engagement_id: str) -> list[Chunk]:
    """Executed commands + their output (audit_log). Only real executions
    (event_type='executed') with a command; output is windowed."""
    out: list[Chunk] = []
    rows = conn.execute(
        "SELECT id, command, target, output, exit_code FROM audit_log "
        "WHERE engagement_id=? AND event_type='executed' "
        "AND command IS NOT NULL AND command != '' ORDER BY id",
        (engagement_id,),
    ).fetchall()
    for r in rows:
        cmd = (r["command"] or "").strip()
        if not cmd:
            continue
        target = (r["target"] or "").strip().lower()
        header = f"$ {cmd}"
        if r["exit_code"] is not None:
            header += f"  (exit {r['exit_code']})"
        windows = _window(r["output"] or "") or [""]
        for i, w in enumerate(windows):
            text = header if not w else f"{header}\n{w}"
            out.append(Chunk(
                engagement_id=engagement_id, source="command", host=target,
                kind="command", text=text,
                ref=f"audit_log:{r['id']}" + (f"#{i}" if len(windows) > 1 else ""),
            ))
    return out


def chunks_from_findings(conn: sqlite3.Connection, engagement_id: str) -> list[Chunk]:
    """Curated / autopilot findings (findings table)."""
    out: list[Chunk] = []
    rows = conn.execute(
        "SELECT id, attack_technique_id, title, description, severity, target "
        "FROM findings WHERE engagement_id=? ORDER BY id", (engagement_id,),
    ).fetchall()
    for r in rows:
        sev = (r["severity"] or "").strip() or "unrated"
        parts = [f"[finding/{sev}] {r['title']}"]
        if r["description"]:
            parts.append(r["description"])
        if r["attack_technique_id"]:
            parts.append(f"ATT&CK: {r['attack_technique_id']}")
        out.append(Chunk(
            engagement_id=engagement_id, source="finding",
            host=(r["target"] or "").strip().lower(), kind=sev,
            text="\n".join(parts), ref=f"findings:{r['id']}",
        ))
    return out


def chunks_from_funnel_nodes(conn: sqlite3.Connection, engagement_id: str) -> list[Chunk]:
    """One chunk per Active Funnel node (active_funnel_nodes). Carries the node's furthest
    stage, alive/eliminated status, operator selection, and whatever each stage enriched into
    `data_json` (ports, tech, title, server, CVEs, …). `data` is a free-form dict — only
    scheme/http_status/title/server/technologies are guaranteed — so it is flattened
    defensively; a missing or malformed blob yields the header line, never an error."""
    out: list[Chunk] = []
    rows = conn.execute(
        "SELECT value, ntype, stage, selected, eliminated_stage, eliminated_reason, data_json "
        "FROM active_funnel_nodes WHERE engagement_id=? ORDER BY value", (engagement_id,),
    ).fetchall()
    for r in rows:
        value = (r["value"] or "").strip()
        if not value:
            continue
        stage = r["stage"] or "seed"
        if r["eliminated_stage"]:
            status = f"eliminated at {r['eliminated_stage']}"
            reason = (r["eliminated_reason"] or "").strip()
            if reason:
                status += f" ({reason})"
        else:
            status = "alive"
        header = (f"[funnel/{stage}] {value} ({r['ntype'] or 'host'})\n"
                  f"status: {status}\n"
                  f"selected: {'yes' if r['selected'] else 'no'}")
        data = _loads(r["data_json"])
        # Promote the Visual/Fingerprint evidence into a labeled line before the raw flattened body,
        # so screenshot/title/detected-tech stay retrievable even when the body truncates.
        visual = _visual_summary(data)
        body = "\n".join(_flatten_json(data))
        text = "\n".join(p for p in (header, visual, body) if p)
        out.append(Chunk(
            engagement_id=engagement_id, source="funnel", host=value.lower(),
            kind=str(stage), text=text, ref=f"funnel_node:{value}",
        ))
    return out


# Engagement-dir files we already surface elsewhere in chat context — don't double-index.
_SKIP_FILES = {"memory.md"}
_TEXT_SUFFIXES = {".md", ".txt", ".json", ".csv", ".log", ".xml"}


def chunks_from_engagement_files(engagement_id: str,
                                 base_dir: str = _ENGAGEMENTS_BASE) -> list[Chunk]:
    """parser_context.md (source='parser') plus any other raw text files in the
    engagement dir (source='file'). Large files are windowed."""
    out: list[Chunk] = []
    eng_dir = Path(base_dir) / engagement_id
    if not eng_dir.is_dir():
        return out
    for path in sorted(eng_dir.iterdir()):
        if not path.is_file() or path.name in _SKIP_FILES:
            continue
        if path.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        try:
            # Decrypt-on-read for encrypted artifacts (e.g. parser_context.md); plaintext files
            # pass through. Decode with errors="replace" only AFTER decryption.
            from src.safeguards import artifact_store
            content = artifact_store.read_text(path, errors="replace")
            if content is None:
                continue
        except Exception as exc:   # OSError, or SecretsError when the vault is locked
            log.info("intel ingest: unreadable file %s: %s", path, exc)
            continue
        is_parser = path.name == "parser_context.md"
        source = "parser" if is_parser else "file"
        kind = "parser" if is_parser else path.name
        windows = _window(content, size=1500, overlap=200, max_windows=40)
        for i, w in enumerate(windows):
            out.append(Chunk(
                engagement_id=engagement_id, source=source, host="", kind=kind,
                text=w, ref=f"{path.name}" + (f"#{i}" if len(windows) > 1 else ""),
            ))
    return out


# ── aggregate ────────────────────────────────────────────────────────────────

def ingest_engagement(engagement_id: str, conn: Optional[sqlite3.Connection] = None,
                      base_dir: str = _ENGAGEMENTS_BASE) -> list[Chunk]:
    """All chunks for an engagement, across every source. Opens its own DB
    connection when one isn't supplied."""
    def _db(c: sqlite3.Connection) -> list[Chunk]:
        chunks: list[Chunk] = []
        for fn in (chunks_from_osint_findings, chunks_from_osint_runs,
                   chunks_from_audit_log, chunks_from_findings, chunks_from_funnel_nodes):
            try:
                chunks.extend(fn(c, engagement_id))
            except _DB_ERR as exc:   # driver-agnostic (stdlib OR sqlcipher3) — see src.database
                log.warning("intel ingest %s failed: %s", fn.__name__, exc)
        return chunks

    if conn is not None:
        out = _db(conn)
    else:
        from src.database import get_conn
        with get_conn() as c:
            out = _db(c)
    out.extend(chunks_from_engagement_files(engagement_id, base_dir))
    # Defang target-authored injection shapes before this text can reach a prompt (ADR 0010).
    # Done once at the aggregate boundary so every stored/retrieved chunk is sanitized, while the
    # per-source chunkers stay raw for unit tests.
    out = [replace(c, text=sanitize_ingested(c.text)) for c in out]
    log.info("intel ingest: %d chunks for engagement %s", len(out), engagement_id)
    return out
