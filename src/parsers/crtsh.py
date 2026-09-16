"""crt.sh JSON parser — Certificate Transparency subdomain enumeration.

crt.sh exposes public Certificate Transparency log data as JSON when queried
with `?output=json`. A single query for `%.example.com` returns every cert
issued to any name under example.com, so the export is a dense, historical
subdomain list — old dev hostnames, retired stacks, and internal-looking
subdomains that stopped resolving are all there. That's exactly the shape
the target ranker wants for attack-surface enrichment.

Detection: JSON list whose first element is a dict with the CT-log fields
`name_value` and either `issuer_ca_id` or `issuer_name`. The `name_value`
field is a newline-separated list of Subject / SAN entries per cert.

Wildcards (`*.example.com`) and email SANs are dropped — the parser emits
only concrete FQDNs. Duplicates across certs are collapsed.
"""
from __future__ import annotations

import re
from typing import Any

from src.parsers.common import Target

# Strict FQDN: labels of a-z0-9 and hyphen (not leading/trailing), 2-63 char TLD.
# Rejects wildcards, emails, IPs, and prose. Matches what httpx.parse_hostlist accepts.
_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*"
    r"\.[a-z]{2,63}$",
    re.IGNORECASE,
)


def is_crtsh(parsed: Any) -> bool:
    """True when `parsed` is a crt.sh `?output=json` export.

    Shape: non-empty list of dicts, first dict has `name_value` plus at least
    one CT-log-specific field (`issuer_ca_id`, `issuer_name`, or `common_name`
    with `not_before`). Distinguishes crt.sh from httpx JSONL (has `url`),
    Nuclei (`template-id`), and generic host lists (not JSON).
    """
    if not isinstance(parsed, list) or not parsed:
        return False
    first = parsed[0]
    if not isinstance(first, dict) or "name_value" not in first:
        return False
    return (
        "issuer_ca_id" in first
        or "issuer_name" in first
        or ("common_name" in first and "not_before" in first)
    )


def _extract_names(row: dict) -> list[str]:
    """Pull every concrete FQDN out of a crt.sh row.

    `name_value` is newline-separated SANs (the primary source). `common_name`
    is the Subject CN and often duplicates the first SAN but occasionally adds
    a name that isn't in the SAN set on old certs.
    """
    seen: set[str] = set()
    out: list[str] = []
    for key in ("name_value", "common_name"):
        val = row.get(key)
        if not val:
            continue
        for raw in str(val).splitlines():
            name = raw.strip().lower().rstrip(".")
            if not name or name.startswith("*."):
                continue          # wildcards are not a target
            if "@" in name:
                continue          # email SAN (S/MIME cert), not a host
            if not _FQDN_RE.match(name):
                continue
            if name in seen:
                continue
            seen.add(name)
            out.append(name)
    return out


def parse_crtsh(parsed: list, targets: list[Target], stats: dict) -> None:
    """Emit each unique FQDN as a low-signal `web-endpoint` target.

    Same shape as `httpx.parse_hostlist` so downstream ranking treats crt.sh
    entries like subfinder output. Cross-row dedupe keeps a domain that appears
    on 20 certs from becoming 20 targets.
    """
    seen: set[str] = set()
    added = 0
    for row in parsed:
        if not isinstance(row, dict):
            continue
        for name in _extract_names(row):
            if name in seen:
                continue
            seen.add(name)
            t = Target(name=name, ttype="web-endpoint", node_id=name)
            t.add("Discovered via Certificate Transparency (crt.sh)", 1, "low")
            targets.append(t)
            added += 1
    stats["crtsh_hosts"] = stats.get("crtsh_hosts", 0) + added
