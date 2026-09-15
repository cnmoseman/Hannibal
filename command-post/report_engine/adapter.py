"""CP → HC report-engine adapter.

The vendored HC report builders (``report_engine/src/api/routes/*``) consume a
Hannibal *finding-row dict* (the shape ``src/findings_store._row_to_finding``
returns) and reach for a handful of HC-local subsystems (``findings_store``,
``database``, …) purely by their ``src.*`` import path. This module is the ONE
place that bridges those expectations onto the Command Post's own store.

Design
------
* A per-request **binding** (a ``contextvars.ContextVar``) carries the CP store
  and the engagement id into the vendored builders. The route wraps a render in
  :func:`report_context`; the ``src.findings_store`` and ``src.database`` shims
  read the binding back out with :func:`current` (they only receive an
  ``engagement_id``, never a store, so a module-level binding is the only seam).
  A ContextVar keeps concurrent report requests isolated.
* :func:`map_findings` turns CP ``AggFinding`` rows into HC finding-row dicts.
* :func:`build_commands` projects the CP per-operator audit log into the
  ``commands=`` list the Technical builder renders.
* :func:`severity_rollup` mirrors HC's exec rollup over a finding list.

STORE CONTRACT (CRITICAL): only methods present on BOTH ``MemoryStore`` (app.py)
and ``PgStore`` (db.py) are called — ``list_findings``, ``list_engagements``,
``operator_audit_for``. Verified against both classes. ``list_findings`` is the
withdrawn-hiding chokepoint in both stores, so ``include_withdrawn=False``
(the default) already excludes withdrawn findings.

stdlib-only on purpose: this imports cleanly in a bare test process, before the
CP app or its heavy deps are wired up.
"""
from __future__ import annotations

import contextvars
import json
from contextlib import contextmanager

# Sources whose findings are the overt Surus offensive scan. Mirrors
# report_full._SURUS_SOURCES; duplicated here so the adapter/tests don't import
# the large builder just to name them.
SURUS_SOURCES = ("surus-nuclei", "surus-cve", "surus-path")


class _ReportCtx:
    __slots__ = ("store", "engagement_id", "redact")

    def __init__(self, store, engagement_id: str, redact: bool = True) -> None:
        self.store = store
        self.engagement_id = engagement_id or ""
        self.redact = redact


_CTX: contextvars.ContextVar = contextvars.ContextVar("report_engine_ctx", default=None)


def current():
    """The active :class:`_ReportCtx`, or ``None`` when nothing is bound. The
    ``findings_store`` / ``database`` shims call this to reach the CP store."""
    return _CTX.get()


def bind(store, engagement_id: str, redact: bool = True):
    """Bind ``store`` + ``engagement_id`` for the current context; returns a token
    for :func:`reset`. Prefer :func:`report_context` in a ``with`` block."""
    return _CTX.set(_ReportCtx(store, engagement_id, redact))


def reset(token) -> None:
    try:
        _CTX.reset(token)
    except (ValueError, LookupError):
        pass


@contextmanager
def report_context(store, engagement_id: str, redact: bool = True):
    """Scope a report render to one CP store + engagement. The vendored builders'
    ``src.findings_store`` / ``src.database`` shims resolve their data through the
    binding this sets, and it is torn down on exit (even on exception)."""
    token = bind(store, engagement_id, redact)
    try:
        yield
    finally:
        reset(token)


# --------------------------------------------------------------------------- #
# Field coercion helpers
# --------------------------------------------------------------------------- #
def _as_list(value) -> list:
    """Decode a str-or-list field (cve_ids / refs) into a plain list of strings.

    CP stores cve_ids either as a JSON string (HC's on-disk form) or as an
    already-decoded list (the AggFinding.data blob). Comma/space separated
    strings degrade gracefully; anything unparseable becomes a single-element
    list so a real id is never silently dropped."""
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(x) for x in value if str(x).strip()]
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return []
        if s[0] in "[{":
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x) for x in parsed if str(x).strip()]
            except (ValueError, TypeError):
                pass
        # comma / whitespace separated fallback
        parts = [p.strip() for p in s.replace(",", " ").split()]
        return [p for p in parts if p]
    return [str(value)]


def _stable_id(fingerprint: str) -> int:
    """A stable positive int id for a finding-row from its fingerprint. The
    builders sort by ``-(f.get('id') or 0)`` and de-dup on id, so it must be
    deterministic across calls but is otherwise opaque."""
    fp = (fingerprint or "").strip()
    if not fp:
        return 0
    try:
        return int(fp[:12], 16)
    except ValueError:
        return abs(hash(fp)) % (10 ** 12)


def _agg_to_row(agg) -> dict:
    """One CP ``AggFinding`` → one HC finding-row dict (the shape the builders +
    ``findings_store`` consume, per ``_finding()`` / ``_row_to_finding()``)."""
    data = agg.data if isinstance(agg.data, dict) else {}
    fp = agg.fingerprint
    row = {
        # core identity / routing
        "id": _stable_id(fp),
        "source": agg.source or "",
        "fingerprint": fp,
        "title": agg.title or "",
        "severity": (agg.severity or "info"),
        "category": data.get("category") or "",
        # HC's _finding sets target = asset; builders read both.
        "asset": agg.asset or "",
        "target": agg.asset or "",
        "endpoint": data.get("endpoint") or "",
        "description": data.get("description") or "",
        "remediation": data.get("remediation") or "",
        "cvss": data.get("cvss"),
        "cve_ids": _as_list(data.get("cve_ids")),
        "cwe": data.get("cwe") or "",
        "epss": data.get("epss"),
        "refs": _as_list(data.get("refs")),
        "evidence": data.get("evidence") or "",
        "command": data.get("command") or "",
        "port": data.get("port"),
        "tech": data.get("tech") or "",
        "url": data.get("url") or "",
        "finding_type": data.get("finding_type") or "",
        # data_json stays a STRING — builders json.loads(f['data_json'] or '{}')
        # for breach cred counts etc.
        "data_json": json.dumps(data),
        # timestamps (harmless extras the builders may probe)
        "first_seen": getattr(agg, "first_seen", "") or "",
        "last_seen": getattr(agg, "last_seen", "") or "",
        # triage / status flags (bools; exploitable is tri-state None/True/False)
        "promoted": bool(getattr(agg, "promoted", False)),
        "active": True,
        "verified": bool(data.get("verified")),
        "false_positive": False,
        "risk_accepted": False,
        "mitigated": False,
        "out_of_scope": bool(data.get("out_of_scope")),
        "do_not_reactivate": False,
        "exploitable": data.get("exploitable"),
    }
    return row


# --------------------------------------------------------------------------- #
# Public adapter surface (used by the shims + the route)
# --------------------------------------------------------------------------- #
def build_eng(engagement_id: str, store) -> dict:
    """The ``eng`` dict the builders expect: ``{id, name}`` (+ scope_json when
    known). Name comes from CP's engagement metadata, falling back to the id."""
    meta = {}
    try:
        meta = store.list_engagements().get(engagement_id, {}) or {}
    except Exception:
        meta = {}
    eng = {"id": engagement_id, "name": meta.get("name") or engagement_id}
    return eng


def map_findings(store, engagement_id: str, *, promoted_only: bool = False,
                 active_only: bool = True) -> list[dict]:
    """CP findings → HC finding-row dicts for ``engagement_id``.

    ``promoted_only`` gates on the CP ``promoted`` triage flag (the same gate the
    builders' Findings section uses). Withdrawn findings are ALWAYS excluded
    (``include_withdrawn=False``) — the CP-specific hide — via list_findings, the
    shared hiding chokepoint on both stores. Rows are severity-then-id sorted so
    the builders' own sort is a no-op on already-ordered input."""
    if not engagement_id or store is None:
        return []
    promoted = True if promoted_only else None
    include_withdrawn = not active_only  # active_only default True → hide withdrawn
    try:
        aggs = store.list_findings(engagement_id, promoted=promoted,
                                   include_withdrawn=include_withdrawn)
    except Exception:
        return []
    rows = [_agg_to_row(a) for a in aggs]
    # (severity rank, -id) — matches HC findings_store.list_findings ordering.
    from src.severity import rank as _rank  # vendored, on sys.path
    rows.sort(key=lambda r: (_rank(r.get("severity")), -(r.get("id") or 0)))
    return rows


def severity_rollup(findings: list[dict]) -> dict:
    """Exec-report rollup over a finding list: count-by-band, worst (posture)
    band, total. Mirrors HC findings_store.severity_rollup exactly."""
    from src.severity import counts as _counts, worst as _worst
    bands = [f.get("severity") for f in findings]
    return {"counts": _counts(bands), "worst": _worst(bands), "total": len(findings)}


def build_commands(store, engagement_id: str) -> list[dict]:
    """CP per-operator audit rows → the ``commands=`` list the Technical builder
    renders via ``_cmd_row`` ({command, output, exit_code, timestamp}). Only rows
    that carry a command string are surfaced (blocked / executed alike)."""
    if not engagement_id or store is None:
        return []
    try:
        rows = store.operator_audit_for(engagement_id)
    except Exception:
        return []
    out: list[dict] = []
    for r in rows:
        cmd = (r.get("command") or "").strip()
        if not cmd:
            continue
        out.append({
            "command": r.get("command") or "",
            "output": r.get("output") or "",
            "exit_code": r.get("exit_code"),
            "timestamp": r.get("ts") or "",
        })
    # execution order by timestamp (stable); operator_audit_for already orders by
    # operator then seq, so re-sort on ts for a single chronological feed.
    out.sort(key=lambda c: c.get("timestamp") or "")
    return out
