"""ASN scope expansion endpoint.

Takes an engagement's known IPs, walks IP → AS → announced prefixes, filters by
keyword and CDN/hosting exclusion, and returns CANDIDATE CIDRs for the operator
to review. Never mutates engagement scope — the review UI writes accepted CIDRs
through the existing PATCH /api/engagements/{id} route.

The heavy lifting lives in `src.osint.asn_expand.expand_scope_from_ips`; this
route is the thin engagement-context wrapper.
"""
from __future__ import annotations

import ipaddress
import json
import logging
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from src.database import get_conn
from src.osint.asn_expand import expand_scope_from_ips

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/asn", tags=["asn"])


class ExpandScopeRequest(BaseModel):
    """Body for POST /api/asn/expand-scope."""
    engagement_id: str = Field(..., description="Engagement whose scope IPs seed the expansion.")
    keywords: Optional[list[str]] = Field(
        default=None,
        description="Org-name keywords that decide which ASes to expand. "
                    "Empty list = expand every non-CDN AS. Omitted = derive from engagement name.",
    )
    extra_ips: Optional[list[str]] = Field(
        default=None,
        description="Additional IPs to consider alongside the engagement's scope IPs.",
    )


def _extract_scope_ips(scope: dict) -> list[str]:
    """Pull every routable IPv4 from an engagement's scope.

    Handles both bare IPs and CIDRs: a /32 becomes its single host, larger CIDRs
    contribute their network address as the AS-lookup seed (RIPEstat/Cymru resolve
    ANY IP in the block to the owning AS, so one address per range is enough).
    Skips private/link-local — public-AS expansion is meaningless for RFC1918.
    """
    ips: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> None:
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            return
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            return
        s = str(ip)
        if s not in seen:
            seen.add(s)
            ips.append(s)

    for v in scope.get("ips", []) or []:
        add(str(v).strip())
    for cidr in scope.get("cidrs", []) or []:
        try:
            net = ipaddress.ip_network(str(cidr).strip(), strict=False)
        except ValueError:
            continue
        add(str(net.network_address))
    return ips


def _default_keywords(engagement_name: str) -> tuple[str, ...]:
    """Derive keyword candidates from the engagement name.

    Takes the significant words (>=3 chars) so an engagement titled
    "ACME Test 2026" seeds keywords ("acme", "test"). The operator can override
    this from the UI; the point is a useful default when they don't.
    """
    kws: list[str] = []
    for tok in (engagement_name or "").lower().split():
        tok = tok.strip(",.:_-")
        if len(tok) >= 3 and tok.isalnum() and tok not in kws:
            kws.append(tok)
    return tuple(kws) or ("test",)


@router.post("/expand-scope")
async def expand_scope(req: ExpandScopeRequest):
    """Walk engagement IPs → AS → prefixes, return REVIEW CANDIDATES.

    Never touches engagement.scope — the UI shows the operator the candidates
    and they PATCH the engagement themselves with the ones they accept.
    """
    with get_conn() as conn:
        row = conn.execute(
            "SELECT name, scope_json FROM engagements WHERE id=?", (req.engagement_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Engagement not found")

    scope = json.loads(row["scope_json"]) if isinstance(row["scope_json"], str) else row["scope_json"]
    ips = _extract_scope_ips(scope)
    if req.extra_ips:
        for extra in req.extra_ips:
            s = str(extra).strip()
            if s and s not in ips:
                ips.append(s)

    if not ips:
        return {"asns": [], "candidates": [], "skipped_cdn": [], "unmatched": [],
                "keywords": [], "seed_ips": []}

    if req.keywords is None:
        keywords = _default_keywords(row["name"])
    else:
        keywords = tuple(k for k in req.keywords if k)

    result = await expand_scope_from_ips(ips, keywords=keywords)
    result["seed_ips"] = ips
    return result
