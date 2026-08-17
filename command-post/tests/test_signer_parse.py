"""Signer CSR-parse helpers — the fail-closed SAN handling (review fix).

_csr_identity itself shells `step certificate inspect` (covered by the docker
e2e), but its pure sub-helpers — normalizing step's SAN arrays and detecting a
subjectAltName extension by OID — are unit-testable against the real JSON shapes
step 0.30.6 emits.
"""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from signer.app import _has_san_extension, _normalize_sans  # noqa: E402


def test_normalize_sans_reads_capitalized_go_keys():
    doc = {
        "DNSNames": ["*.internal"],
        "IPAddresses": ["AQIDBA=="],          # net.IP -> base64 string
        "EmailAddresses": ["alice@team"],
        "URIs": [{"Scheme": "spiffe"}],        # url.URL -> object
    }
    out = _normalize_sans(doc)
    kinds = {s.split(":", 1)[0] for s in out}
    assert kinds == {"DNS", "IP", "EMAIL", "URI"}
    assert "EMAIL:alice@team" in out


def test_normalize_sans_empty_when_no_sans():
    assert _normalize_sans({}) == []
    assert _normalize_sans({"DNSNames": [], "EmailAddresses": None}) == []


def test_has_san_extension_detects_oid():
    assert _has_san_extension(
        {"Extensions": [{"id": "2.5.29.17", "critical": False, "value": "x"}]}) is True
    # OID may arrive as a list of ints on some step versions.
    assert _has_san_extension({"Extensions": [{"id": [2, 5, 29, 17]}]}) is True
    # A different extension OID is not a SAN.
    assert _has_san_extension({"Extensions": [{"id": "2.5.29.19"}]}) is False
    assert _has_san_extension({}) is False
    assert _has_san_extension({"ExtraExtensions": [{"id": "2.5.29.17"}]}) is True
