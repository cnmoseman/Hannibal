"""Integration: default-ON secrets redaction across the report builders.

With redact=True (the default) a generated Technical report, its offline .zip bundle, and
the exec / Findings report mask breach plaintext passwords + hashes (structural cell mask)
and embedded API keys (final patterns sweep), and emit the honest redaction banner. With
redact=False every raw value passes through unchanged (the explicit operator opt-out)."""
from __future__ import annotations

import io
import json
import zipfile

import src.osint.screenshots as ss
from src.api.routes.report_full import _build_report_html, build_report_bundle
from src.api.routes.exec_report import _build_exec_report_html

_ENG = {"id": "e1", "name": "Acme"}
# Assembled at runtime so the fixture value is not a committed literal secret (gitleaks/
# detect-private-key clean); the redactor still sees the full AWS-key shape.
_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
_HASH = "5f4dcc3b5aa7" + "65d61d8327deb882cf99"   # md5("password"), assembled (no committed literal)

# A Dehashed plaintext password + hash (Breach Results section, via a persisted finding).
_DEHASHED_FINDING = {
    "source": "dehashed", "finding_type": "breach", "title": "Breach lookup",
    "severity": "high", "created_at": "now",
    "data_json": json.dumps({"dehashed_results": [
        {"email": "vic@acme.com", "password": "huntersecret2024",
         "hashed_password": _HASH}]}),
}
# An opt-in breach_creds scan row → Breached Credentials section (pw + hash cells).
_BREACH_RUN = {
    "target": "acme.com", "mode": "passive", "status": "ok",
    "findings_json": json.dumps([{"type": "finding", "check": "breach_creds", "data": {
        "sources": ["LinkedIn"], "match": "exact",
        "results": [{"email": "vic@acme.com", "dehashed": [
            {"email": "vic@acme.com", "password": "S3cretPassword12",
             "hash": "abcd1234deadbeef00", "database": "LinkedIn", "year": "2016"}]}]}}]),
}
# An embedded AWS key inside a manual finding blob (caught only by the final HTML sweep).
_KEY_FINDING = {
    "source": "manual", "finding_type": "note", "title": "leaked key",
    "created_at": "now",
    "data_json": json.dumps({"note": f"found key {_AWS} in a repo"}),
}


def test_report_masks_breach_creds_and_embedded_key_by_default():
    page = _build_report_html(_ENG, [_BREACH_RUN], [_DEHASHED_FINDING, _KEY_FINDING])
    # Raw plaintext passwords / hashes / key are gone.
    assert "huntersecret2024" not in page
    assert _HASH not in page
    assert "S3cretPassword12" not in page
    assert _AWS not in page
    # Their masked forms are present.
    assert "hunt…024" in page          # dehashed plaintext password, masked
    assert "S3cr…d12" in page          # breach-cred password, masked
    # The report honestly labels the redaction.
    assert "Redacted for export" in page


def test_report_raw_when_redaction_off():
    page = _build_report_html(_ENG, [_BREACH_RUN], [_DEHASHED_FINDING, _KEY_FINDING],
                              redact=False)
    assert "huntersecret2024" in page
    assert "S3cretPassword12" in page
    assert _AWS in page
    assert "Redacted for export" not in page   # no banner when nothing is masked


def test_bundle_zip_reflects_redaction(monkeypatch, tmp_path):
    monkeypatch.setattr(ss, "SHOT_ROOT", tmp_path)   # no screenshots dir → zip is html-only
    data = build_report_bundle(_ENG, [_BREACH_RUN], [_DEHASHED_FINDING, _KEY_FINDING])
    z = zipfile.ZipFile(io.BytesIO(data))
    page = z.read("index.html").decode("utf-8")
    assert "huntersecret2024" not in page
    assert _AWS not in page
    assert "Redacted for export" in page


def test_bundle_zip_raw_when_redaction_off(monkeypatch, tmp_path):
    monkeypatch.setattr(ss, "SHOT_ROOT", tmp_path)
    data = build_report_bundle(_ENG, [_BREACH_RUN], [_DEHASHED_FINDING, _KEY_FINDING],
                               redact=False)
    page = zipfile.ZipFile(io.BytesIO(data)).read("index.html").decode("utf-8")
    assert "huntersecret2024" in page
    assert _AWS in page


def test_exec_report_observed_credential_exposure_masked_by_default():
    page = _build_exec_report_html(_ENG, [_BREACH_RUN], [], classification="CONFIDENTIAL")
    assert "S3cretPassword12" not in page      # plaintext password masked
    assert "S3cr…d12" in page                  # its masked form present
    # Off → raw passes through.
    raw = _build_exec_report_html(_ENG, [_BREACH_RUN], [], classification="CONFIDENTIAL",
                                  redact=False)
    assert "S3cretPassword12" in raw
