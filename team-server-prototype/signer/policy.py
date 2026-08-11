"""Pure signer policy — the decisions the CSR-signing sidecar makes BEFORE it ever
shells out to step-ca. Kept separate from the service so they are unit-testable
without step or a network.

The sidecar's job is narrow on purpose: it will only ever issue a short-lived
CLIENT leaf whose identity is exactly `operator:<operator_id>` and which carries no
server-cert / wildcard identifiers. Enforcing that HERE (not only via an step-ca
provisioner policy) is defense in depth: even a compromised Command Post that hands
the signer a CSR with a smuggled `*.internal` dNSName or a second operator's email
gets refused, because `step ca sign` would otherwise reproduce those CSR SANs into
the issued certificate.

The operator-id shape comes from core.certs.valid_operator_id — the ONE validator
shared with the trust store, so what the signer mints always reads back through
core.certs.operator_id_from_subject.
"""

from __future__ import annotations

from core.certs import valid_operator_id  # re-exported: single source of truth

__all__ = ["valid_operator_id", "expected_cn", "cn_authorized",
           "sans_authorized", "csr_authorized"]


def expected_cn(operator_id: str) -> str:
    """The one CN this operator is allowed to receive."""
    return f"operator:{operator_id}"


def cn_authorized(requested_cn: str, operator_id: str) -> bool:
    """True iff the CSR's CN is exactly operator:<operator_id>.

    Default-deny: a missing CN, a mismatched id, or a malformed operator_id all
    fail, so the signer never issues a cert whose identity it didn't dictate.
    """
    if not valid_operator_id(operator_id):
        return False
    return (requested_cn or "").strip() == expected_cn(operator_id)


def sans_authorized(sans: list[str], operator_id: str) -> bool:
    """True iff the CSR carries NO SANs at all.

    The operator's identity is the CN (operator:<id>), and the real enrollment CSR is
    CN-only — src/team_server/enroll.build_csr adds no SANs "because the CP signer
    requires exactly this shape". So the signer refuses EVERY SAN, of every kind:
      * dNSName / IPAddress / URI are the server-cert and wildcard vectors, and
      * an rfc822Name (EMAIL) SAN's DOMAIN is attacker-controllable — only its local
        part could be tied to the operator id — so a compromised Command Post could
        smuggle `alice@attacker.example` into the issued leaf.
    Default-deny keeps the signer minting nothing but the CN identity it dictates; a
    deployment that genuinely needs operator SANs must add them deliberately, with a
    domain policy, not inherit a permissive default.
    """
    if not valid_operator_id(operator_id):
        return False
    return not (sans or [])


def csr_authorized(cn: str, sans: list[str], operator_id: str) -> bool:
    """The whole gate: CN must be operator:<id> AND every SAN must be allowed."""
    return cn_authorized(cn, operator_id) and sans_authorized(sans, operator_id)
