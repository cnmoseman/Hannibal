"""Active-scan first sprint: nmap -sV, TLS inspection, security headers, redirect
scope-gate, and HostThrottle wiring."""
import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from src.osint import active_probe as ap
from src.osint import active


# ── tech-targeted nuclei tag selection ───────────────────────────────────────

def test_tech_to_nuclei_tags_maps_stack_and_dedupes():
    tags = active.tech_to_nuclei_tags(["WordPress", "PHP", "Apache httpd"], server="Apache/2.4")
    assert "wordpress" in tags and "wp-plugin" in tags and "php" in tags
    assert "apache" in tags
    assert len(tags) == len(set(tags))          # de-duped (apache appears once)


def test_tech_to_nuclei_tags_matches_server_banner_and_is_empty_when_unknown():
    assert "iis" in active.tech_to_nuclei_tags([], server="Microsoft-IIS/10.0")
    assert active.tech_to_nuclei_tags([], server="") == []
    assert active.tech_to_nuclei_tags(["SomeUnknownThing"]) == []


# ── registrable-domain scope gate ───────────────────────────────────────────

def test_registrable_domain_basic():
    assert ap.registrable_domain("www.example.com") == "example.com"
    assert ap.registrable_domain("a.b.example.com") == "example.com"
    assert ap.registrable_domain("example.com") == "example.com"


def test_registrable_domain_multi_tld():
    assert ap.registrable_domain("shop.example.co.uk") == "example.co.uk"


def test_host_in_scope():
    assert ap.host_in_scope("example.com", "www.example.com")
    assert ap.host_in_scope("example.com", "example.com")
    assert not ap.host_in_scope("example.com", "evil.com")
    assert not ap.host_in_scope("example.com", "")


def test_host_in_scope_ip_exact():
    assert ap.host_in_scope("1.2.3.4", "1.2.3.4")
    assert not ap.host_in_scope("1.2.3.4", "1.2.3.5")


# ── security headers ─────────────────────────────────────────────────────────

def test_security_headers_all_present():
    headers = {
        "Strict-Transport-Security": "max-age=63072000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    r = ap.analyze_security_headers(headers)
    assert r["missing"] == []
    assert r["grade"] == "A"


def test_security_headers_missing_flagged():
    r = ap.analyze_security_headers({"Server": "nginx"})
    assert "HSTS" in r["missing"]
    assert "Content-Security-Policy" in r["missing"]
    assert r["grade"] == "F"  # 4+ core headers missing


def test_security_headers_nosniff_wrong_value():
    r = ap.analyze_security_headers({"X-Content-Type-Options": "sniff"})
    assert any("X-Content-Type-Options" in w for w in r["weak"])


def test_security_headers_cors_wildcard():
    r = ap.analyze_security_headers({"Access-Control-Allow-Origin": "*"})
    assert r["cors"] == "*"
    assert any("CORS" in w for w in r["weak"])


def test_security_headers_cookie_flags():
    r = ap.analyze_security_headers({}, cookies=["sid=abc; Path=/"])
    assert any("sid" in c and "secure" in c for c in r["cookie_issues"])


# ── TLS certificate summary (generated self-signed cert) ────────────────────

def _make_cert(days_valid=365, san=("example.com", "www.example.com")):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "example.com"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Inc"),
    ])
    now = datetime.now(timezone.utc)
    not_after = now + timedelta(days=days_valid)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_after - timedelta(days=365))
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in san]), critical=False)
    )
    return builder.sign(key, hashes.SHA256())


def test_summarize_cert_extracts_san_and_expiry():
    cert = _make_cert(days_valid=100)
    out = ap.summarize_cert(cert, protocol="TLSv1.3")
    assert out["subject_cn"] == "example.com"
    assert "www.example.com" in out["san_hosts"]
    assert 95 <= out["days_until_expiry"] <= 100
    assert out["expired"] is False
    assert out["tls_protocol"] == "TLSv1.3"


def test_summarize_cert_flags_expired_and_weak_protocol():
    cert = _make_cert(days_valid=-5)
    out = ap.summarize_cert(cert, protocol="TLSv1")
    assert out["expired"] is True
    assert any("expired" in i for i in out["issues"])
    assert any("weak TLS protocol" in i for i in out["issues"])


def test_summarize_cert_flags_self_signed():
    cert = _make_cert()
    out = ap.summarize_cert(cert, protocol="TLSv1.3")
    assert any("self-signed" in i for i in out["issues"])


# ── nmap XML parsing ─────────────────────────────────────────────────────────

_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0" extrainfo="Ubuntu">
          <cpe>cpe:/a:nginx:nginx:1.18.0</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="closed"/>
      </port>
    </ports>
  </host>
</nmaprun>"""


def test_parse_nmap_xml():
    svcs = ap.parse_nmap_xml(_NMAP_XML)
    by_port = {s["port"]: s for s in svcs}
    assert by_port[443]["service"] == "https"
    assert by_port[443]["product"] == "nginx"
    assert by_port[443]["version"] == "1.18.0"
    assert "cpe:/a:nginx:nginx:1.18.0" in by_port[443]["cpe"]
    assert by_port[22]["product"] == "OpenSSH"
    assert by_port[3306]["state"] == "closed"


def test_parse_nmap_xml_bad_input():
    assert ap.parse_nmap_xml("not xml") == []


# ── XML entity-declaration guard (audit L7 / M15) ────────────────────────────
_XXE_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun [ <!ENTITY lol "lol"> ]>
<nmaprun><host><address addr="9.9.9.9" addrtype="ipv4"/>
  <ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>"""


def test_parse_nmap_xml_refuses_entity_declarations():
    # A doc that declares internal entities (billion-laughs / XXE) is refused → empty,
    # never handed to stdlib ElementTree for expansion.
    assert ap.parse_nmap_xml(_XXE_XML) == []


def test_parse_nmap_open_hosts_refuses_entity_declarations():
    assert ap._parse_nmap_open_hosts(_XXE_XML) == set()


def test_parse_nmap_deep_refuses_entity_declarations():
    assert ap.parse_nmap_deep(_XXE_XML) == {"open_ports": [], "os": "", "host_scripts": []}


def test_benign_doctype_without_entity_still_parses():
    # nmap's own `<!DOCTYPE nmaprun>` carries no <!ENTITY and must still parse.
    xml = ('<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n<nmaprun><host>'
           '<address addr="1.2.3.4" addrtype="ipv4"/>'
           '<ports><port protocol="tcp" portid="80"><state state="open"/></port></ports>'
           '</host></nmaprun>')
    assert ap._parse_nmap_open_hosts(xml) == {"1.2.3.4"}


def test_nmap_service_scan_no_binary_returns_none():
    with patch("src.osint.active_probe.nmap_scan.shutil.which", return_value=None):
        assert asyncio.run(ap.nmap_service_scan("example.com", [80, 443])) is None


def test_nmap_service_scan_rejects_unsafe_host():
    with patch("src.osint.active_probe.nmap_scan.shutil.which", return_value="/usr/bin/nmap"):
        assert asyncio.run(ap.nmap_service_scan("evil.com; rm -rf /", [80])) is None


# ── nmap web-port pre-filter (liveness) ──────────────────────────────────────

_NMAP_BULK_XML = """<?xml version="1.0"?>
<nmaprun>
  <host><address addr="1.1.1.1" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host>
  <host><address addr="2.2.2.2" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="closed"/></port></ports></host>
  <host><address addr="3.3.3.3" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="8080"><state state="open"/></port></ports></host>
</nmaprun>"""


def test_parse_nmap_open_hosts_returns_only_ips_with_open_ports():
    assert ap._parse_nmap_open_hosts(_NMAP_BULK_XML) == {"1.1.1.1", "3.3.3.3"}   # 2.2.2.2 closed-only


def test_parse_nmap_open_hosts_bad_input():
    assert ap._parse_nmap_open_hosts("not xml") == set()


def test_nmap_web_alive_fail_open_without_binary():
    # Fail-open: no nmap → None, so the caller pre-filters nothing and probes everything.
    with patch("src.osint.active_probe.web_alive.shutil.which", return_value=None):
        assert asyncio.run(ap.nmap_web_alive(["1.2.3.4"])) is None


# ── active.py integration: redirect scope-gate + nmap-first port scan ────────

def _probe(url_final: str, target_host: str = "example.com"):
    req = httpx.Request("GET", url_final)
    resp = httpx.Response(
        200, request=req,
        headers={"Server": "nginx", "X-Content-Type-Options": "nosniff",
                 "set-cookie": "sid=abc; Path=/"},
        content=b"<title>Home</title>",
    )
    client = MagicMock()
    client.get = AsyncMock(return_value=resp)
    return asyncio.run(active._probe_url(client, "http://example.com", target_host))


def test_probe_in_scope_returns_security_and_tech():
    out = _probe("http://www.example.com/")
    assert out["status"] == 200
    assert "off_scope_redirect" not in out
    assert out["security"]["grade"]  # analysis ran
    assert any("nginx" in t for t in out["technologies"])


def test_probe_off_scope_redirect_is_gated():
    out = _probe("http://evil.com/landing")
    assert out["off_scope_redirect"] == "evil.com"
    assert "technologies" not in out  # did not fingerprint the stranger


def test_port_scan_prefers_nmap():
    async def _fake_nmap(host, ports, timeout=120.0):
        return [{"port": 443, "protocol": "tcp", "state": "open", "service": "https",
                 "product": "nginx", "version": "1.18.0", "extrainfo": "", "cpe": []},
                {"port": 3306, "protocol": "tcp", "state": "closed", "service": "mysql",
                 "product": "", "version": "", "extrainfo": "", "cpe": []}]
    with patch("src.osint.active.nmap_service_scan", _fake_nmap):
        r = asyncio.run(active.port_scan("example.com"))
    assert r["method"] == "nmap"
    assert [p["port"] for p in r["open_ports"]] == [443]
    assert r["open_ports"][0]["version"] == "1.18.0"


def test_port_scan_falls_back_when_no_nmap():
    async def _no_nmap(host, ports, timeout=120.0):
        return None
    def _refuse(host, port):
        raise ConnectionError("refused")
    with patch("src.osint.active.nmap_service_scan", _no_nmap), \
         patch("src.osint.active._tcp_connect", _refuse):
        r = asyncio.run(active.port_scan("example.com"))
    assert r["method"] == "tcp-connect"
    assert r["open_ports"] == []


def test_nuclei_selects_by_tags_not_severity_floor():
    """#6: exposure/misconfig/takeover templates are selected by tag, and no
    severity floor is applied (which would AND-drop info/low templates)."""
    captured = {}

    class _Proc:
        async def communicate(self):
            line = (b'{"template-id":"exposed-git","info":{"name":"Exposed .git",'
                    b'"severity":"medium","tags":["exposure"]},"matched-at":"http://x/.git/"}\n')
            return (line, b"")

    async def _fake_exec(*cmd, **kw):
        captured["cmd"] = list(cmd)
        return _Proc()

    with patch("src.osint.active.shutil.which", return_value="/usr/bin/nuclei"), \
         patch("src.osint.active.asyncio.create_subprocess_exec", _fake_exec):
        r = asyncio.run(active.nuclei_scan("example.com"))

    cmd = captured["cmd"]
    assert "-tags" in cmd and "-severity" not in cmd
    tags = cmd[cmd.index("-tags") + 1]
    assert "exposure" in tags and "takeover" in tags and "default-login" in tags
    assert r["count"] == 1
    assert r["findings"][0]["template"] == "exposed-git"
