"""GitLeaks upload parser — detection, finding shape, and (critically) redaction.

The highest-risk requirement for this integration: gitleaks -f json embeds the raw
Secret/Match verbatim. parse_gitleaks MUST redact every credential before it reaches a
Target reason (or anything downstream). These tests feed a KNOWN secret and assert the
raw value is absent from every produced field."""
from __future__ import annotations

import json

from src.parsers import classify_upload, gitleaks
from src.parsers import _attack_for
from src.parsers.common import Target, rank

# A known, distinctive credential we can grep for after parsing. If any assertion
# ever finds this verbatim in a stored field, redaction has failed.
RAW_SECRET = "AKIAIOSFODNN7EXAMPLE1234567890XYZ"

GITLEAKS_JSON = json.dumps([
    {
        "RuleID": "aws-access-token",
        "Description": "AWS Access Key",
        "File": "config/prod.env",
        "StartLine": 12,
        "EndLine": 12,
        "Commit": "a1b2c3d4",
        "Author": "dev",
        "Email": "dev@example.com",
        "Match": f"AWS_KEY={RAW_SECRET}",
        "Secret": RAW_SECRET,
        "Fingerprint": "config/prod.env:aws-access-token:12",
    },
    {
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "File": "src/app.py",
        "StartLine": 88,
        "EndLine": 88,
        "Commit": "",
        "Match": "api_key = 'sk_live_deadbeefcafebabe1234'",
        "Secret": "sk_live_deadbeefcafebabe1234",
        "Fingerprint": "src/app.py:generic-api-key:88",
    },
]).encode()


def test_is_gitleaks_detects_array_shape():
    assert gitleaks.is_gitleaks(GITLEAKS_JSON) is True
    # Not gitleaks: empty array, a dict, and unrelated JSON.
    assert gitleaks.is_gitleaks(b"[]") is False
    assert gitleaks.is_gitleaks(b'{"RuleID": "x"}') is False
    assert gitleaks.is_gitleaks(b'[{"foo": 1}]') is False


def test_classify_routes_gitleaks_to_parser():
    assert classify_upload("gitleaks.json", GITLEAKS_JSON) == "parser"


def test_parse_produces_secret_targets_tagged_cleartext_cred():
    targets: list[Target] = []
    stats: dict = {}
    gitleaks.parse_gitleaks(GITLEAKS_JSON, targets, stats)

    assert len(targets) == 2                      # one Target per leaking file
    for t in targets:
        assert t.type == "secret"
        assert "cleartext-cred" in t.tags
        assert t.reasons

    assert stats["gitleaks_findings"] == 2
    assert stats["gitleaks_files"] == 2


def test_location_and_attack_mapping():
    targets: list[Target] = []
    gitleaks.parse_gitleaks(GITLEAKS_JSON, targets, {})
    ranked = rank(targets)
    aws = next(t for t in ranked if t["name"] == "config/prod.env")

    # Location is File:StartLine.
    assert any("config/prod.env:12" in r["text"] for r in aws["reasons"])
    # cleartext-cred → T1552.001 via the shared mapper.
    attack = _attack_for(aws)
    assert any("T1552.001" in a for a in attack)


def test_raw_secret_is_redacted_everywhere():
    """REDACTION PROOF — the raw credential must never appear in any stored field."""
    targets: list[Target] = []
    stats: dict = {}
    gitleaks.parse_gitleaks(GITLEAKS_JSON, targets, stats)
    ranked = rank(targets)

    # Serialize the entire finalized result and assert neither raw secret survives.
    blob = json.dumps(ranked)
    assert RAW_SECRET not in blob, "raw AWS secret leaked into a stored finding"
    assert "sk_live_deadbeefcafebabe1234" not in blob, "raw API key leaked into a stored finding"

    # And a masked sample IS present (the finding is still useful).
    assert "AKIA" in blob                          # redacted head retained
    assert "chars)" in blob                        # redaction length annotation


def test_ingest_via_analyze_uploads_end_to_end():
    """The full upload path routes the blob to the gitleaks parser and never leaks."""
    from src.parsers import analyze_uploads
    result = analyze_uploads([("gitleaks.json", GITLEAKS_JSON)])
    assert "gitleaks" in result["sources"]
    assert result["target_count"] == 2
    assert RAW_SECRET not in json.dumps(result)
