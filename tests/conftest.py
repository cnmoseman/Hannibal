"""Test-suite bootstrap.

The local-API auth layer (audit Critical #1) enforces a loopback Host header and an
hb_auth token cookie on every /api request. The ~2000-test suite predates it and
builds TestClients that send neither, so we disable auth for the whole suite by
setting the env kill-switch AT IMPORT TIME — before any test imports src.main and
create_app() wires the middleware (_auth_active is read per-request, but the value
must already be set when the first request runs). test_api_auth.py re-enables it
per-test via monkeypatch to exercise the contract.
"""
import os

os.environ["HANNIBAL_API_AUTH"] = "off"
