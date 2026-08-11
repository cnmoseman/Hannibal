"""The Command Post has two trust zones. Only `/v1/push` is network-facing (an
operator authenticates with their API key); every management and dashboard route
is host-only, reachable solely from the Command Post host over loopback. This
stops a remote operator from enrolling themselves, revoking a teammate, toggling
the server, or reading the aggregate dashboard."""
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from src.api.routes.team_server import _require_local
from src.main import create_app


class _Req:
    """Minimal stand-in for a Starlette Request carrying only .client.host."""
    def __init__(self, host):
        self.client = type("C", (), {"host": host})() if host is not None else None


# IPv4 loopback, IPv6 loopback, and IPv4-mapped loopback in dotted / uppercase /
# hex-compressed forms — all must be accepted (the last two guard the ipv4_mapped
# unwrap; a naive lowercase string-slice would wrongly reject them).
@pytest.mark.parametrize("host", [
    "127.0.0.1", "127.0.0.5", "::1",
    "::ffff:127.0.0.1", "::FFFF:127.0.0.1", "::ffff:7f00:1",
])
def test_local_gate_allows_loopback(host):
    assert _require_local(_Req(host)) is None


@pytest.mark.parametrize("host", [
    "172.26.132.8",   # WSL / LAN address a remote operator would arrive on
    "192.168.1.50",   # another operator on the LAN
    "10.8.0.3",       # VPN peer
    "203.0.113.9",    # public address
    "::ffff:172.26.132.8",  # a LAN peer delivered as IPv4-mapped IPv6 is still remote
    None,             # missing client info → fail closed
    "not-an-ip",      # unparseable (e.g. TestClient's "testclient") → fail closed
])
def test_local_gate_blocks_everything_else(host):
    with pytest.raises(HTTPException) as ei:
        _require_local(_Req(host))
    assert ei.value.status_code == 403


# Full-stack: routes carrying the LocalOnly dependency, exercised through the app.
MANAGEMENT = [
    ("get", "/api/team-server/status", None),
    ("get", "/api/team-server/operators", None),
    ("post", "/api/team-server/operators", {"name": "mallory"}),
    ("delete", "/api/team-server/operators/abc123", None),
    ("post", "/api/team-server/enable", None),
    ("post", "/api/team-server/disable", None),
    ("get", "/api/team-server/findings", None),
    ("get", "/api/team-server/metrics", None),
    ("get", "/api/team-server/activity", None),
    ("post", "/api/team-server/findings/eng/fp/promote", {"promoted": True}),
]


def _call(client, method, path, body):
    return getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)


def test_management_rejects_a_real_remote_peer():
    # A genuine parseable LAN IP (not just the fail-closed unparseable path) is rejected
    # through the full dependency stack — every host-only route returns 403.
    client = TestClient(create_app(), client=("172.26.132.8", 51000))
    for method, path, body in MANAGEMENT:
        r = _call(client, method, path, body)
        assert r.status_code == 403, f"{method.upper()} {path} should be host-only, got {r.status_code}"


def test_management_reachable_from_loopback():
    # The positive path: a loopback peer (the host's own console) passes the gate and
    # reaches the handler. /status returns 200 with the enabled flag.
    client = TestClient(create_app(), client=("127.0.0.1", 51000))
    r = client.get("/api/team-server/status")
    assert r.status_code == 200
    assert "enabled" in r.json()


def test_push_is_network_facing_and_only_key_gated():
    # push is NOT behind the local gate: a genuine remote peer reaches it and is stopped
    # by the operator key, not by locality. Missing key → 422 (header required); a bogus
    # key → 403 from _require_operator (never a locality 403).
    client = TestClient(create_app(), client=("172.26.132.8", 51000))
    r = client.post("/api/team-server/v1/push", json={"engagement_id": "x", "findings": []})
    assert r.status_code == 422
    r2 = client.post("/api/team-server/v1/push",
                     json={"engagement_id": "x", "findings": []},
                     headers={"X-Operator-Key": "definitely-not-valid"})
    assert r2.status_code == 403
