"""Config/doc-alignment regressions for the CP security audit (Unit B).

Pure file-parsing tests — no server, DB, or TLS infra needed:
  S6  the production mTLS nginx listener (:8443) offers TLS 1.2 + 1.3 (S6 CLOSED
      2026-08-30 after the tls13-canary proved 1.3 client-cert auth on the deployed
      image; the temporary :8444 canary door was then retired). Deprecated stays off.
  S7  the CERT_TTL default in .env.example must agree with docker-compose.yml,
      so a signer request can never exceed the provisioner cap (the 502 bug).
"""

from __future__ import annotations

import re
from pathlib import Path

CP_ROOT = Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (CP_ROOT / rel).read_text(encoding="utf-8")


# ── S6: TLS on the mTLS door (prod door offers 1.2 + 1.3; canary retired) ───────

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


def test_nginx_prod_door_offers_tls12_and_tls13_excludes_deprecated():
    conf = _read("nginx/nginx.conf.template")
    blocks = _server_blocks(conf)
    prod = [b for b in blocks if re.search(r"^\s*listen\s+8443\s+ssl", b, re.MULTILINE)]
    assert len(prod) == 1, "expected exactly one production listener (listen 8443 ssl)"
    protos = _protos(prod[0])
    # S6 CLOSED (2026-08-30): the tls13-canary proved 1.3 client-cert auth on the deployed
    # image, so the production door now offers BOTH TLS 1.2 and 1.3.
    assert "TLSv1.2" in protos and "TLSv1.3" in protos, \
        "the production mTLS door must offer TLS 1.2 AND 1.3 (S6 promoted)"
    # Deprecated versions must never be allowed.
    assert "TLSv1.1" not in protos and "TLSv1" not in protos and "SSLv3" not in protos
    # The door must still enforce mTLS (verify the client cert + reject the unverified).
    assert "ssl_verify_client optional" in prod[0]
    assert "$ssl_client_verify != SUCCESS" in prod[0]


def test_nginx_canary_door_retired():
    # S6 is closed: the temporary :8444 canary listener that once offered 1.3 for the live
    # re-verify was removed when 1.3 was promoted to :8443. Guard against any 8444 listener
    # creeping back into the template.
    conf = _read("nginx/nginx.conf.template")
    assert not re.search(r"^\s*listen\s+8444\s+ssl", conf, re.MULTILINE), \
        "the :8444 TLS 1.3 canary listener was retired when 1.3 was promoted to :8443"


def test_compose_has_no_canary_publish():
    # The canary port publish (CP_CANARY_PUBLISH -> :8444) was removed with the canary door.
    compose = _read("docker-compose.yml")
    assert "8444" not in compose, "no :8444 canary publish should remain in docker-compose.yml"
    assert "CP_CANARY_PUBLISH" not in compose, \
        "CP_CANARY_PUBLISH was retired with the canary door"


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
