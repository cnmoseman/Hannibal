"""crt.sh JSON parser — Certificate Transparency subdomain enumeration."""
from __future__ import annotations

import json

from src.parsers import analyze_uploads, classify_upload
from src.parsers.crtsh import is_crtsh


# A realistic crt.sh `?output=json` payload for `%.example.com`. Includes:
# - a wildcard SAN (`*.example.com`) that must NOT become a target
# - multiple SANs per cert on `name_value` (newline-separated)
# - duplicate FQDNs across certs (must dedupe to one target)
# - an S/MIME cert with an email SAN (must be dropped)
# - CN that mirrors the first SAN (must not double-count)
_CRTSH = [
    {
        "issuer_ca_id": 16418,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
        "common_name": "example.com",
        "name_value": "example.com\n*.example.com\napi.example.com",
        "id": 9876543210,
        "entry_timestamp": "2024-08-01T12:00:00",
        "not_before": "2024-08-01T00:00:00",
        "not_after": "2024-11-01T00:00:00",
        "serial_number": "abc123",
    },
    {
        "issuer_ca_id": 16418,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
        "common_name": "api.example.com",           # duplicates SAN in row 1
        "name_value": "api.example.com\nstaging.example.com\ndev.example.com",
        "id": 9876543211,
        "entry_timestamp": "2024-08-15T12:00:00",
        "not_before": "2024-08-15T00:00:00",
        "not_after": "2024-11-15T00:00:00",
        "serial_number": "def456",
    },
    {
        "issuer_ca_id": 233,
        "issuer_name": "C=US, O=DigiCert Inc",
        "common_name": "admin@example.com",           # S/MIME cert — email SAN, drop
        "name_value": "admin@example.com",
        "id": 9876543212,
        "not_before": "2024-01-01T00:00:00",
        "not_after": "2025-01-01T00:00:00",
    },
]


def test_crtsh_extracts_unique_fqdns():
    res = analyze_uploads([("crtsh.json", json.dumps(_CRTSH).encode())])
    assert "crt.sh" in res["sources"]
    names = {t["name"] for t in res["targets"]}
    # Concrete FQDNs from name_value across both real certs
    assert names == {"example.com", "api.example.com", "staging.example.com",
                     "dev.example.com"}
    # api.example.com appeared twice — must dedupe to one target
    api_targets = [t for t in res["targets"] if t["name"] == "api.example.com"]
    assert len(api_targets) == 1
    # Every target is a low-signal web-endpoint discovery
    for t in res["targets"]:
        assert t["type"] == "web-endpoint"
        assert t["severity"] == "low"
        assert any("crt.sh" in r["text"] for r in t["reasons"])
    # Stat counter matches
    assert res["stats"]["crtsh_hosts"] == 4


def test_crtsh_drops_wildcards_and_emails():
    res = analyze_uploads([("crtsh.json", json.dumps(_CRTSH).encode())])
    names = {t["name"] for t in res["targets"]}
    assert "*.example.com" not in names
    assert "admin@example.com" not in names


def test_crtsh_classifier_recognizes_shape():
    assert classify_upload("crtsh.json", json.dumps(_CRTSH).encode()) == "parser"
    # A generic file name still works — detection is by content, not filename.
    assert classify_upload("export.json", json.dumps(_CRTSH).encode()) == "parser"


def test_crtsh_detector_rejects_lookalikes():
    # httpx JSONL shape (has `url`, not `name_value`)
    httpx_like = [{"url": "https://a.com", "status_code": 200, "name_value": "not-a-cert"}]
    assert is_crtsh(httpx_like) is False
    # Empty list
    assert is_crtsh([]) is False
    # Dict instead of list
    assert is_crtsh({"name_value": "x"}) is False
    # List with name_value but no CT fields
    assert is_crtsh([{"name_value": "a.com"}]) is False
