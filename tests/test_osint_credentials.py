"""save_credentials must never wipe an existing encrypted store it cannot decrypt.

Regression guard for the review finding: _load_creds() returns {} on a decrypt
failure, and the old save path rebuilt from {} and overwrote the store — silently
destroying every previously-saved key when the passphrase in effect didn't match.
"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes.osint import router
from src.osint.api_services import all_field_keys
from src.safeguards import secrets


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.delenv("HANNIBAL_SECRET", raising=False)
    monkeypatch.chdir(tmp_path)          # data/* resolves under tmp
    secrets.clear_session_passphrase()
    yield
    secrets.clear_session_passphrase()


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_save_refuses_and_preserves_store_on_passphrase_mismatch(tmp_path):
    field = sorted(all_field_keys())[0]
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    enc = data_dir / "credentials.json.enc"

    # Store one credential under passphrase A.
    secrets.set_session_passphrase("AAAAAAAA")
    enc.write_bytes(secrets.encrypt({field: "keep-me"}))
    before = enc.read_bytes()

    # A different session passphrase B → save must REFUSE (409) and leave the store intact.
    secrets.set_session_passphrase("BBBBBBBB")
    r = _client().post("/api/osint/credentials", json={"fields": {field: "new-value"}})
    assert r.status_code == 409
    assert enc.read_bytes() == before, "existing encrypted store must not be overwritten"


def test_save_locked_is_refused(tmp_path):
    # No passphrase in effect → refuse (never write plaintext / wipe).
    field = sorted(all_field_keys())[0]
    r = _client().post("/api/osint/credentials", json={"fields": {field: "x"}})
    assert r.status_code == 400


def test_save_succeeds_and_round_trips_when_unlocked(tmp_path):
    field = sorted(all_field_keys())[0]
    secrets.set_session_passphrase("good-passphrase")
    r = _client().post("/api/osint/credentials", json={"fields": {field: "sekret"}})
    assert r.status_code == 200
    stored = secrets.decrypt((tmp_path / "data" / "credentials.json.enc").read_bytes())
    assert stored[field] == "sekret"
