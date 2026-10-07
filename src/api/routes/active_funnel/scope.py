"""Active-funnel scope mutation — apply the operator's per-CIDR ASN-expansion review
into engagement scope (the single scope-write path here; audited, operator-gated)."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone

from fastapi import HTTPException
from pydantic import BaseModel

from src.database import get_conn
from src.safeguards.scope_gate import parse_scope

from ._router import router
from ._common import _require_engagement

# ── ASN scope expansion — apply operator review (operator-gated) ──────────────
# Candidate CIDRs are surfaced by POST /api/asn/expand-scope; the operator's per-CIDR
# Add/Deny is applied here — the single scope-mutation path. Passive + audited; scope
# changes only on an explicit operator click.

class ScopeCandidatesRequest(BaseModel):
    add: list[str] = []                 # CIDRs the operator chose to ADD to in-scope
    deny: list[str] = []                # CIDRs the operator chose to DENY (out_of_scope)


@router.post("/{engagement_id}/scope-candidates")
async def apply_scope_candidates(engagement_id: str, body: ScopeCandidatesRequest) -> dict:
    """Apply the operator's per-CIDR review into engagement scope: `add` → in-scope "cidrs",
    `deny` → "out_of_scope" (the canonical deny key the funnel gate AND the command gate both
    honor). The ONLY scope-mutation path here; runs only on an explicit operator click. Every
    CIDR is validated + canonicalized first; the read-modify-write is one transaction so a
    concurrent scope edit can't clobber it, and entries are deduped so scope_json stays clean."""
    def _norm(items: list[str]) -> tuple[list[str], list[str]]:
        good: list[str] = []
        bad: list[str] = []
        for x in items or []:
            try:
                good.append(str(ipaddress.ip_network(str(x).strip(), strict=False)))
            except ValueError:
                bad.append(str(x))
        return good, bad

    add_ok, add_bad = _norm(body.add)
    deny_ok, deny_bad = _norm(body.deny)
    invalid = add_bad + deny_bad
    if invalid:
        raise HTTPException(status_code=400, detail=f"invalid CIDR(s): {', '.join(invalid)}")

    with get_conn() as conn:
        # BEGIN IMMEDIATE so the read-modify-write of scope_json is ONE atomic transaction: a
        # concurrent scope writer waits on the RESERVED lock (busy_timeout) instead of racing on
        # a stale read and silently clobbering a just-added/denied CIDR. get_conn commits on exit.
        conn.execute("BEGIN IMMEDIATE")
        _require_engagement(conn, engagement_id)
        row = conn.execute("SELECT scope_json FROM engagements WHERE id=?",
                           (engagement_id,)).fetchone()
        try:
            scope_data = json.loads(row["scope_json"]) if row and row["scope_json"] else {}
        except (ValueError, TypeError):
            scope_data = {}
        if not isinstance(scope_data, dict):
            scope_data = {}

        def _merge(key: str, additions: list[str]) -> None:
            cur = scope_data.get(key)
            base = [str(x) for x in cur] if isinstance(cur, list) else ([str(cur)] if cur else [])
            scope_data[key] = list(dict.fromkeys(base + additions))   # dedup, first-seen order

        _merge("cidrs", add_ok)
        _merge("out_of_scope", deny_ok)
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute("UPDATE engagements SET scope_json=?, updated_at=? WHERE id=?",
                     (json.dumps(scope_data), ts, engagement_id))

    scope = parse_scope(scope_data)
    return {
        "cidrs": [str(c) for c in scope.cidrs],
        "ips": list(scope.extra_ips),
        "domains": list(scope.domains),
        "out_of_scope": [str(c) for c in scope.deny_cidrs] + list(scope.deny_domains),
    }
