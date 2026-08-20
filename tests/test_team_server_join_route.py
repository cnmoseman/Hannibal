"""POST /api/team-server/join — persistence + validation.

Exercises the route function directly (the LocalOnly gate is a decorator dependency
and is covered elsewhere): join_command_post and the config write are mocked so we
assert the route writes the key/cert/CA to disk and repoints the client config.
"""

from __future__ import annotations

import stat

import pytest
from fastapi import HTTPException

from src.api.routes import team_server as ts
from src.team_server.enroll import JoinResult


def test_join_route_persists_certs_and_config(tmp_path, monkeypatch):
    captured: dict = {}
    monkeypatch.setattr(ts, "_CERT_DIR", tmp_path / "cp_certs")
    monkeypatch.setattr(ts, "join_command_post", lambda base_url, operator_id, token, **kw: JoinResult(
        operator_id="carol",
        key_pem=b"-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----\n",
        cert_pem="-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n",
        ca_pem="-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n",
    ))
    monkeypatch.setattr(ts, "_persist_cp", lambda updates: captured.update(updates))
    dummy = ts.CommandPostSettings(enabled=True, base_url="https://cp:8443", operator_id="carol")
    monkeypatch.setattr(ts, "_current", lambda: dummy)

    out = ts.join(ts.JoinRequest(base_url="https://cp:8443/", operator_id="carol",
                                 token="tok", ca_cert="", verify_tls=True))
    assert out is dummy

    d = tmp_path / "cp_certs"
    assert (d / "carol.key").read_bytes().startswith(b"-----BEGIN PRIVATE KEY")
    assert "leaf" in (d / "carol.crt").read_text()
    assert "ca" in (d / "carol-ca.crt").read_text()
    # Config now points at the saved files, is enabled, base_url trimmed.
    assert captured["enabled"] is True
    assert captured["operator_id"] == "carol"
    assert captured["base_url"] == "https://cp:8443"       # trailing slash stripped
    assert captured["client_key"].endswith("carol.key")
    assert captured["client_cert"].endswith("carol.crt")
    assert captured["ca_cert"].endswith("carol-ca.crt")
    # The private key is not world-readable.
    assert not (d / "carol.key").stat().st_mode & stat.S_IROTH


def test_join_route_rejects_unsafe_operator_id():
    with pytest.raises(HTTPException) as e:
        ts.join(ts.JoinRequest(base_url="https://cp:8443", operator_id="../evil", token="t"))
    assert e.value.status_code == 400


def test_join_route_refuses_cp_returned_mismatched_id(tmp_path, monkeypatch):
    # A hostile/MITM'd CP echoes a traversal id; the route must refuse and never
    # build a filename from it (path-traversal / arbitrary write defense).
    monkeypatch.setattr(ts, "_CERT_DIR", tmp_path / "cp_certs")
    monkeypatch.setattr(ts, "join_command_post", lambda base_url, operator_id, token, **kw: JoinResult(
        operator_id="../../../../etc/evil", key_pem=b"k", cert_pem="c", ca_pem="ca"))
    monkeypatch.setattr(ts, "_persist_cp", lambda updates: None)
    with pytest.raises(HTTPException) as e:
        ts.join(ts.JoinRequest(base_url="https://cp:8443", operator_id="carol", token="t"))
    assert e.value.status_code == 400


def test_join_route_forces_verify_tls_when_ca_present(tmp_path, monkeypatch):
    captured: dict = {}
    monkeypatch.setattr(ts, "_CERT_DIR", tmp_path / "cp_certs")
    monkeypatch.setattr(ts, "join_command_post", lambda base_url, operator_id, token, **kw: JoinResult(
        operator_id="carol",
        key_pem=b"-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----\n",
        cert_pem="leaf", ca_pem="ca-pem"))
    monkeypatch.setattr(ts, "_persist_cp", lambda updates: captured.update(updates))
    monkeypatch.setattr(ts, "_current", lambda: ts.CommandPostSettings())
    # Operator unchecked Verify TLS, but a CA was obtained -> stored verify is forced on.
    ts.join(ts.JoinRequest(base_url="https://cp:8443", operator_id="carol", token="t",
                           ca_cert="", verify_tls=False))
    assert captured["verify_tls"] is True
    assert captured["ca_cert"].endswith("carol-ca.crt")


def test_join_route_requires_base_url_and_token():
    with pytest.raises(HTTPException):
        ts.join(ts.JoinRequest(base_url="", operator_id="carol", token="t"))
    with pytest.raises(HTTPException):
        ts.join(ts.JoinRequest(base_url="https://cp:8443", operator_id="carol", token=""))


# ── POST /config/ca — rotate the pinned team CA without a new token ────────────

class _CfgOp:
    """get_config() stand-in whose command_post carries an operator_id."""
    def __init__(self, operator_id: str):
        self.command_post = type("CP", (), {"operator_id": operator_id})()


def test_rotate_ca_writes_pem_and_repoints(tmp_path, monkeypatch):
    captured: dict = {}
    monkeypatch.setattr(ts, "_CERT_DIR", tmp_path / "cp_certs")
    monkeypatch.setattr(ts, "get_config", lambda: _CfgOp("carol"))
    monkeypatch.setattr(ts, "_persist_cp", lambda updates: captured.update(updates))
    dummy = ts.CommandPostSettings(operator_id="carol")
    monkeypatch.setattr(ts, "_current", lambda: dummy)

    # A real, base64-decodable cert body (DER begins 0x30 0x82 -> ASN.1 SEQUENCE).
    body = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"
    pem = f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"
    out = ts.rotate_ca(ts.CaRotateRequest(ca_cert=pem))
    assert out is dummy
    # PEM landed beside the operator's certs and config repoints at it, verify forced on.
    assert body in (tmp_path / "cp_certs" / "carol-ca.crt").read_text()
    assert captured["ca_cert"].endswith("carol-ca.crt")
    assert captured["verify_tls"] is True


def test_rotate_ca_rejects_non_pem(monkeypatch):
    monkeypatch.setattr(ts, "get_config", lambda: _CfgOp("carol"))
    with pytest.raises(HTTPException) as e:
        ts.rotate_ca(ts.CaRotateRequest(ca_cert="not a certificate"))
    assert e.value.status_code == 400


def test_rotate_ca_rejects_header_with_garbage_body(monkeypatch):
    # The footgun: right PEM header, undecodable body. Must be refused BEFORE it is
    # written + pinned + verify forced on (which would then break every handshake).
    monkeypatch.setattr(ts, "get_config", lambda: _CfgOp("carol"))
    bad = "-----BEGIN CERTIFICATE-----\n@@@ not base64 @@@\n-----END CERTIFICATE-----\n"
    with pytest.raises(HTTPException) as e:
        ts.rotate_ca(ts.CaRotateRequest(ca_cert=bad))
    assert e.value.status_code == 400


def test_rotate_ca_requires_enrollment(monkeypatch):
    # No operator id yet (never joined) -> refuse; nothing to name the CA file after.
    monkeypatch.setattr(ts, "get_config", lambda: _CfgOp(""))
    pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
    with pytest.raises(HTTPException) as e:
        ts.rotate_ca(ts.CaRotateRequest(ca_cert=pem))
    assert e.value.status_code == 400


# ── PATCH /assignments/{id} — accepted set agrees with the Command Post ────────

def test_update_assignment_rejects_assigned(monkeypatch):
    # "assigned" is the lead's create state; the CP operator PATCH only takes
    # {in_progress, done}. Reject it here so the operator surface is consistent
    # end to end rather than forwarding a status the CP would 400 on.
    called: dict = {}
    monkeypatch.setattr(ts.sync, "set_assignment_status",
                        lambda cp, aid, status: called.setdefault("status", status))
    with pytest.raises(HTTPException) as e:
        ts.update_assignment(1, ts.AssignmentStatusUpdate(status="assigned"))
    assert e.value.status_code == 400
    assert "in_progress" in e.value.detail and "done" in e.value.detail
    # The route rejected before ever forwarding to the Command Post.
    assert "status" not in called


@pytest.mark.parametrize("status", ["in_progress", "done"])
def test_update_assignment_forwards_advance_states(monkeypatch, status):
    # Both operator-settable states pass validation and reach the CP unchanged.
    called: dict = {}
    monkeypatch.setattr(ts, "get_config", lambda: _Cfg())
    monkeypatch.setattr(ts.sync, "set_assignment_status",
                        lambda cp, aid, s: called.update(aid=aid, status=s) or {"ok": True})
    out = ts.update_assignment(7, ts.AssignmentStatusUpdate(status=status))
    assert out == {"ok": True}
    assert called == {"aid": 7, "status": status}


class _Cfg:
    """Minimal stand-in so update_assignment's get_config().command_post resolves."""
    command_post = object()


# ── GET /deconfliction — the team map, forwarded from the Command Post ─────────

def test_deconfliction_route_returns_team_map(monkeypatch):
    monkeypatch.setattr(ts, "get_config", lambda: _Cfg())
    fake = [{"engagement_id": "e1", "value": "8.8.8.8", "types": ["ip"],
             "operators": [{"operator": "alice", "status": "in_progress"},
                           {"operator": "bob", "status": "assigned"}], "collision": True}]
    captured: dict = {}
    monkeypatch.setattr(ts.sync, "fetch_deconfliction",
                        lambda cp, eng: captured.update(eng=eng) or fake)
    out = ts.deconfliction(engagement_id="e1")
    assert out == {"targets": fake}
    assert captured["eng"] == "e1"  # the engagement is forwarded to the CP client


def test_deconfliction_route_surfaces_cp_error(monkeypatch):
    monkeypatch.setattr(ts, "get_config", lambda: _Cfg())

    def _boom(cp, eng):
        raise ts.PushError("carol not enrolled in e9")

    monkeypatch.setattr(ts.sync, "fetch_deconfliction", _boom)
    with pytest.raises(HTTPException) as e:
        ts.deconfliction(engagement_id="e9")
    assert e.value.status_code == 400 and "not enrolled" in e.value.detail
