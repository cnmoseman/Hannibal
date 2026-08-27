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


# ── S6: TLS 1.2 pin on the mTLS listener (1.3 deferred pending live re-verify) ──

def test_nginx_pins_tls12_and_excludes_deprecated():
    conf = _read("nginx/nginx.conf.template")
    m = re.search(r"^\s*ssl_protocols\s+([^;]+);", conf, re.MULTILINE)
    assert m, "no ssl_protocols directive found in nginx.conf.template"
    protos = m.group(1).split()
    assert "TLSv1.2" in protos, "TLS 1.2 must be enabled on the mTLS listener"
    # 1.3 is intentionally NOT offered here yet: it 400'd valid client certs under
    # `ssl_verify_client optional` on the deployed image — re-enable only after a live re-verify.
    assert "TLSv1.3" not in protos, "TLS 1.3 stays deferred until live mTLS re-verify (S6)"
    # And the deprecated versions must never be allowed.
    assert "TLSv1.1" not in protos and "TLSv1" not in protos and "SSLv3" not in protos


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
