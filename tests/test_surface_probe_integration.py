"""Integration harness for the EASM surface probe — drives the REAL network path.

The unit tests in ``test_surface_probe.py`` fake all IO. This harness instead stands
up a throwaway HTTP server on 127.0.0.1 and runs the detection modules against it with
their *real* default IO (real httpx client, real socket, real redirect handling), so
the seam the unit tests skip — default fetch → classifier → fan-out → DB aggregation →
score movement — is actually exercised. No external network, no new dependencies.

Three fidelity levels:
  L1  each hannibal-* module's own default fetch, per crafted path (real socket)
  L2  probe_surface fan-out with real page IO, one host (DNS resolvers stubbed)
  L3  probe_engagement_surface -> rescore_engagement against a temp DB (score moves)

DNS-driven signals (takeover, mail) inherently can't be local, so their resolvers are
stubbed; everything downstream of the resolver — fingerprint match, page fetch, scoring
— stays real.
"""
from __future__ import annotations

import asyncio
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import src.database as db
from src.osint import http_client, login_panel, security_headers, server_hygiene
from src.osint import takeover, tls_posture, web_signals
from src.scoring.persist import rescore_engagement
from src.scoring.surface_probe import probe_engagement_surface, probe_surface

# ── crafted fixture responses: path -> (status, body, extra headers) ──────────
_ADMIN_BODY = ('<html><head><title>Admin Login</title></head><body>'
               '<form><input type="password" name="pw"></form></body></html>')
_CORE_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}
_ROUTES: dict[str, tuple[int, str, dict]] = {
    "/admin": (200, _ADMIN_BODY, {"Server": "Apache/2.2.15"}),
    "/listing": (200, "<html><head><title>Index of /</title></head><body>[DIR]</body></html>", {}),
    "/debug": (200, "<html><body>Werkzeug Debugger\nTraceback (most recent call last):</body></html>", {}),
    "/forbidden": (403, "<html><body>Forbidden</body></html>", {}),
    "/boom": (500, "<html><body>Internal Server Error</body></html>", {}),
    "/github-unclaimed": (200, "<html><body>There isn't a GitHub Pages site here.</body></html>", {}),
    "/clean": (200, "<html><body>ok</body></html>", dict(_CORE_HEADERS)),
    "/downgrade": (301, "", {"Location": "http://127.0.0.1/"}),   # HTTPS→HTTP (TLS tier)
}


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        status, body, headers = _ROUTES.get(self.path.split("?")[0], (404, "not found", {}))
        payload = body.encode("utf-8")
        self.send_response_only(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # silence per-request stderr logging
        pass


@pytest.fixture(scope="module")
def base_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


# ── L1: real default fetch, per module, per path ─────────────────────────────
def test_secheaders_missing_on_bare_response(base_url):
    p = asyncio.run(security_headers.assess(base_url + "/admin"))
    assert "missing_sec_headers" in p.signals
    assert p.grade == "F"


def test_secheaders_clean_when_all_present(base_url):
    p = asyncio.run(security_headers.assess(base_url + "/clean"))
    assert p.signals == frozenset()
    assert p.grade == "A"


def test_web_signals_dir_listing(base_url):
    r = asyncio.run(web_signals.check(base_url + "/listing"))
    assert "dir_listing" in r.signals


def test_web_signals_debug_page(base_url):
    r = asyncio.run(web_signals.check(base_url + "/debug"))
    assert "debug_pages" in r.signals


def test_web_signals_version_disclosure(base_url):
    r = asyncio.run(web_signals.check(base_url + "/admin"))
    assert "version_disclosure" in r.signals


def test_web_signals_status_exposure(base_url):
    assert "http_403" in asyncio.run(web_signals.check(base_url + "/forbidden")).signals
    assert "http_5xx" in asyncio.run(web_signals.check(base_url + "/boom")).signals


def test_server_hygiene_eol(base_url):
    r = asyncio.run(server_hygiene.check(base_url + "/admin"))
    assert "eol_servers" in r.signals


def test_login_panel_detects_plaintext_admin(base_url):
    d = asyncio.run(login_panel.check(base_url + "/admin"))
    assert {"http_login", "admin_titles", "high_value_login"} <= set(d.signals)


def test_takeover_confirmed_over_real_fetch(base_url):
    async def resolve_cname(host):
        return "myapp.github.io"

    async def fetch(url):  # real httpx to the fixture's unclaimed-page body
        async with http_client.async_client(follow_redirects=True) as c:
            r = await c.get(base_url + "/github-unclaimed")
            return r.status_code, r.text

    v = asyncio.run(takeover.check("blog.acme.test", resolve_cname=resolve_cname, fetch=fetch))
    assert v.confidence == "confirmed"
    assert v.service == "github-pages"


# ── L2: probe_surface fan-out with real page IO (DNS resolvers stubbed) ───────
def test_probe_surface_fans_out_over_real_socket(base_url):
    async def tls_gather(host):
        return {}                       # no local TLS listener; skip cleanly

    async def resolve_cname(host):
        return None                     # keep hermetic (no real DNS)

    async def resolve_txt(name):
        return []

    async def has_dnssec(domain):
        return False

    out = asyncio.run(probe_surface(
        apex="acme.test", web_urls=[base_url + "/admin"], subdomains=[],
        tls_gather=tls_gather, resolve_cname=resolve_cname,
        resolve_txt=resolve_txt, has_dnssec=has_dnssec))

    entry = next(e for e in out["asset_signals"] if e["host"] == "127.0.0.1")
    sigs = set(entry["signals"])
    assert {"http_login", "admin_titles", "high_value_login",
            "eol_servers", "missing_sec_headers", "version_disclosure"} <= sigs
    assert out["mail"] and out["mail"][0]["dmarc_policy"] == "none"


# ── L3: DB-backed end-to-end — signals reach a persisted, moved score ─────────
def test_probe_engagement_surface_moves_score(base_url, tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    events = [{"check": "http_probe",
               "data": {"best": {"url": base_url + "/listing", "status": 200,
                                 "title": "", "technologies": []}}}]
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','Acme','{}','active','now','now')")
        c.execute("INSERT INTO osint_runs (engagement_id,target,mode,status,findings_json,started_at) "
                  "VALUES (?,?,?,?,?,?)",
                  ("e1", "acme.test", "passive", "complete", json.dumps(events), "now"))

    probe = asyncio.run(probe_engagement_surface("e1"))
    # dir_listing is emitted ONLY by the live probe (not the scorer's web-list parse),
    # so its presence proves the real fetch of /listing ran end to end.
    assert any("dir_listing" in e["signals"] for e in probe["asset_signals"])

    surface = rescore_engagement("e1", extra=probe)
    assert surface["report_score"] > 0

    with db.get_conn() as c:
        n = c.execute("SELECT COUNT(*) n FROM osint_findings "
                      "WHERE engagement_id='e1' AND source='asset_score'").fetchone()["n"]
    assert n >= 1


# ── Tier 2: TLS tier — real handshake against a self-signed cert ──────────────
def _mint_expired_wildcard_cert(dirpath):
    """A self-signed, EXPIRED, *.local wildcard cert. Exercises self_signed +
    expired_tls + wildcard_cert through the real gather (cryptography is already a dep)."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=400))
            .not_valid_after(now - datetime.timedelta(days=30))            # expired
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("*.local")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_pem, key_pem = dirpath / "cert.pem", dirpath / "key.pem"
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption()))
    return str(cert_pem), str(key_pem)


@pytest.fixture(scope="module")
def tls_url(tmp_path_factory):
    cert_pem, key_pem = _mint_expired_wildcard_cert(tmp_path_factory.mktemp("tls"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_pem, key_pem)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


async def _fetch_headers_verify_off(url):   # for server_hygiene (no redirect follow)
    async with http_client.async_client(follow_redirects=False, verify=False) as c:
        r = await c.get(url)
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}


async def _fetch_body_verify_off(url):      # for login_panel
    async with http_client.async_client(follow_redirects=True, verify=False) as c:
        r = await c.get(url)
        return r.status_code, r.text


def test_tls_posture_flags_self_signed_expired_wildcard(tls_url):
    # This is the case the pre-fix _default_gather graded 'A' (empty getpeercert under
    # CERT_NONE); the binary-form parse now reads the real cert over a live handshake.
    p = asyncio.run(tls_posture.assess(tls_url))
    assert {"self_signed", "expired_tls", "wildcard_cert"} <= set(p.signals)
    assert p.grade == "F"


def test_downgrade_redirect_over_tls(tls_url):
    r = asyncio.run(server_hygiene.check(f"https://{tls_url}/downgrade",
                                         fetch=_fetch_headers_verify_off))
    assert "downgrade_redirect" in r.signals


def test_https_auth_over_tls(tls_url):
    d = asyncio.run(login_panel.check(f"https://{tls_url}/admin",
                                      fetch=_fetch_body_verify_off))
    assert {"https_auth", "admin_titles"} <= set(d.signals)
