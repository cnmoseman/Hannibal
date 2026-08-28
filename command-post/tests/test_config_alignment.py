"""Config/doc-alignment regressions for the CP security audit (Unit B).

Pure file-parsing tests — no server, DB, or TLS infra needed:
  S6  the mTLS nginx listener is pinned to TLS 1.2 (a test-verified pin: TLS 1.3 with
      `ssl_verify_client optional` 400'd valid client certs on the deployed image; 1.3
      stays deferred until a live mTLS re-verify). Deprecated versions must stay off.
  S7  the CERT_TTL default in .env.example must agree with docker-compose.yml,
      so a signer request can never exceed the provisioner cap (the 502 bug).
"""

from __future__ import annotations

import re
from pathlib import Path

CP_ROOT = Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (CP_ROOT / rel).read_text(encoding="utf-8")


# ── S6: TLS pins per listener (prod door 1.2-only; canary door offers 1.3) ──────

def _server_blocks(conf: str) -> list[str]:
    """Split the nginx http{} into its individual `server { ... }` blocks (brace-matched)."""
    blocks: list[str] = []
    i = 0
    while True:
        start = conf.find("server {", i)
        if start == -1:
            break
        depth = 0
        j = conf.find("{", start)
        k = j
        while k < len(conf):
            if conf[k] == "{":
                depth += 1
            elif conf[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        blocks.append(conf[start:k + 1])
        i = k + 1
    return blocks


def _protos(block: str) -> list[str]:
    m = re.search(r"^\s*ssl_protocols\s+([^;]+);", block, re.MULTILINE)
    assert m, "no ssl_protocols directive found in server block"
    return m.group(1).split()


def test_nginx_prod_door_pins_tls12_and_excludes_deprecated():
    conf = _read("nginx/nginx.conf.template")
    blocks = _server_blocks(conf)
    prod = [b for b in blocks if re.search(r"^\s*listen\s+8443\s+ssl", b, re.MULTILINE)]
    assert len(prod) == 1, "expected exactly one production listener (listen 8443 ssl)"
    protos = _protos(prod[0])
    assert "TLSv1.2" in protos, "TLS 1.2 must be enabled on the production mTLS door"
    # 1.3 is intentionally NOT offered on the PRODUCTION door yet: it 400'd valid client
    # certs under `ssl_verify_client optional` on the deployed image. Promote it here only
    # after the canary (below) confirms 1.3 client-cert auth on a live re-verify.
    assert "TLSv1.3" not in protos, "TLS 1.3 stays deferred on the production door (S6)"
    # And the deprecated versions must never be allowed.
    assert "TLSv1.1" not in protos and "TLSv1" not in protos and "SSLv3" not in protos


def test_nginx_canary_door_offers_tls13_for_reverify():
    # The S6 canary: a SECOND listener (8444) that additionally offers TLS 1.3 so a live
    # operator-agent can prove 1.3 client-cert auth on the deployed image. Still no
    # deprecated protocols. Bound to loopback by docker-compose, not internet-exposed.
    conf = _read("nginx/nginx.conf.template")
    blocks = _server_blocks(conf)
    canary = [b for b in blocks if re.search(r"^\s*listen\s+8444\s+ssl", b, re.MULTILINE)]
    assert len(canary) == 1, "expected exactly one TLS 1.3 canary listener (listen 8444 ssl)"
    protos = _protos(canary[0])
    assert "TLSv1.2" in protos and "TLSv1.3" in protos, \
        "the canary door must offer BOTH TLS 1.2 and 1.3 (the whole point of S6 re-verify)"
    assert "TLSv1.1" not in protos and "TLSv1" not in protos and "SSLv3" not in protos
    # It must still enforce mTLS (verify the client cert) — same door, just a higher TLS floor.
    assert "ssl_verify_client optional" in canary[0]
    assert "$ssl_client_verify != SUCCESS" in canary[0]


def test_nginx_canary_matches_production_security_directives():
    # The canary block is a deliberate copy of the production door (only listen + TLS
    # version differ). Its value depends on it staying a FAITHFUL copy of every
    # security-critical directive — the X-SSL-Client-* header strips (anti-spoof), the
    # X-CP-Proxy-Auth injection (proof-of-proxy), the mTLS verify gate, and the /admin
    # block. This guards against silent drift: harden the production door but forget the
    # canary and the 8444 door quietly becomes a header-injection / identity-spoof path.
    conf = _read("nginx/nginx.conf.template")
    blocks = _server_blocks(conf)
    prod = next(b for b in blocks if re.search(r"^\s*listen\s+8443\s+ssl", b, re.MULTILINE))
    canary = next(b for b in blocks if re.search(r"^\s*listen\s+8444\s+ssl", b, re.MULTILINE))

    def _security_lines(block: str) -> list[str]:
        # Every header the door strips to "" (anti-spoof) + how it sets the proxy secret +
        # the mTLS verify gate + the /admin lockout — normalized, order-independent.
        lines = re.findall(r'proxy_set_header\s+\S+\s+"[^"]*";', block)
        lines += re.findall(r'if\s*\(\$ssl_client_verify[^\)]*\)\s*\{\s*return\s+403;\s*\}', block)
        lines += re.findall(r'location\s+/admin\s*\{\s*return\s+404;\s*\}', block)
        return sorted(re.sub(r"\s+", " ", ln).strip() for ln in lines)

    assert _security_lines(prod), "no security directives parsed from the production block"
    assert _security_lines(canary) == _security_lines(prod), (
        "canary door drifted from production: its X-SSL-Client-* strips / proxy-auth "
        "injection / mTLS gate no longer match the :8443 door — keep the two in sync."
    )


def test_nginx_canary_published_to_loopback_by_default():
    # The canary must NOT be internet-exposed by default: the compose publish defaults to a
    # loopback host_ip so only an on-box (SSH) client can reach 8444 unless a lead opts in.
    compose = _read("docker-compose.yml")
    m = re.search(r"CP_CANARY_PUBLISH:-([^}]+)\}:8444", compose)
    assert m, "canary port 8444 must be published via a CP_CANARY_PUBLISH default"
    assert m.group(1).startswith("127.0.0.1"), \
        "canary default publish must bind loopback (127.0.0.1), not the internet"


# ── S7: CERT_TTL default agrees between .env.example and docker-compose.yml ─────

def _env_cert_ttl() -> str:
    env = _read(".env.example")
    m = re.search(r"^\s*CERT_TTL=(\S+)", env, re.MULTILINE)
    assert m, "CERT_TTL not set in .env.example"
    return m.group(1)


def _compose_cert_ttl_defaults() -> list[str]:
    compose = _read("docker-compose.yml")
    # CERT_TTL: ${CERT_TTL:-87600h}
    vals = re.findall(r"CERT_TTL:\s*\$\{CERT_TTL:-(\S+?)\}", compose)
    assert vals, "no CERT_TTL default found in docker-compose.yml"
    return vals


def test_cert_ttl_env_matches_compose_default():
    env_ttl = _env_cert_ttl()
    compose_defaults = _compose_cert_ttl_defaults()
    assert len(set(compose_defaults)) == 1, \
        f"compose CERT_TTL defaults disagree with each other: {compose_defaults}"
    assert env_ttl == compose_defaults[0], (
        f".env.example CERT_TTL={env_ttl} must match the docker-compose default "
        f"{compose_defaults[0]}; a lower env value re-opens the enrollment 502 "
        "(signer request > provisioner cap)."
    )


def test_cert_ttl_is_the_long_lived_default():
    # The working deploy uses the 10y (87600h) cert; guard against a silent drop
    # back to the stale 2160h that caused the enrollment 502.
    assert _env_cert_ttl() == "87600h"
