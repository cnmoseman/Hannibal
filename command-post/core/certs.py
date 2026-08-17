"""App-layer identity & authorization decisions.

The mTLS handshake itself (chain validation, key ownership) is the ASGI
server's / step-ca's job. These helpers model the decisions the *application*
still owns once a cert is presented: map a cert subject to an operator id,
reject certs whose fingerprint isn't on the trust list (the P0 "unknown cert
rejected" test), and enforce engagement-scoped RBAC on pushes.
"""

from __future__ import annotations

import re

# The canonical operator-id shape — the SINGLE source of truth shared by the
# signer's CN policy and anywhere an operator id is minted/accepted, so the two
# can't drift (a CN the signer issues must be one operator_id_from_subject reads
# back). Safe charset only: no ':' (would break the "operator:<id>" CN prefix) and
# no whitespace/control that could smuggle a second RDN.
_OPERATOR_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def valid_operator_id(operator_id: object) -> bool:
    """True iff operator_id is a well-formed identifier (str, safe charset, 1..64
    chars). Non-str input is REJECTED, never raised on — this is a boundary check."""
    return isinstance(operator_id, str) and _OPERATOR_ID_RE.match(operator_id) is not None


def operator_id_from_subject(subject: dict) -> str:
    """Derive an operator id from a cert subject.

    Accepts a CN of the form ``operator:<id>`` or a SAN of the form
    ``<id>@team``. The derived id is run back through valid_operator_id — the
    SAME single-source-of-truth check the signer mints against — BEFORE it is
    returned, so a subject the signer never would have issued (``operator:../..``,
    ``operator:a b``, an over-length or junk SAN local-part) can't smuggle an
    unvalidated id onto the read path where it would flow into RBAC lookups,
    audit stamping, and assignment scoping. Anything that isn't a well-formed
    operator identity (missing, empty, wrong shape, invalid charset) -> "" —
    the not-an-operator sentinel callers already 403 on. Default-deny: a present
    but malformed CN is rejected outright and does NOT fall through to the SAN,
    so a valid SAN can't rescue a tampered CN.
    """
    if not isinstance(subject, dict):
        return ""

    cn = subject.get("CN") or subject.get("commonName")
    if isinstance(cn, str) and cn.startswith("operator:"):
        oid = cn.split(":", 1)[1].strip()
        return oid if valid_operator_id(oid) else ""

    san = subject.get("SAN") or subject.get("subjectAltName")
    if isinstance(san, str) and "@" in san:
        oid = san.split("@", 1)[0].strip()
        return oid if valid_operator_id(oid) else ""

    return ""


def is_trusted(cert_fingerprint: str, trusted: set[str]) -> bool:
    """True only if the presented fingerprint is on the trust list.

    Default-deny: a missing/empty/unknown fingerprint is rejected. This is the
    server's gate against certs it didn't issue.
    """
    if not cert_fingerprint:
        return False
    return cert_fingerprint in trusted


def authorize(operator_id: str, engagement_id: str,
              rbac: dict[str, set[str]]) -> bool:
    """Engagement-scoped RBAC: may this operator push to this engagement?

    True only if the operator is enrolled in the target engagement.
    """
    if not operator_id or not engagement_id:
        return False
    return engagement_id in rbac.get(operator_id, set())
