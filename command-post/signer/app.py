"""CSR-signing sidecar — the ONLY process that holds a CA signing credential.

Internal-only (no public port; not behind nginx). The Command Post POSTs
{csr, operator_id} to /sign with a shared bearer secret; this service verifies the
CSR asks for exactly identity operator:<operator_id> AND carries no server-cert /
wildcard SANs (signer.policy), then shells out to `step ca sign` under a
provisioner constrained to short-lived operator:* client leaves, and returns
{cert, ca}. It never runs the operator's tools and never signs anything but that
one shape — so even a Command Post compromise can only obtain operator client
certs, not arbitrary ones.

Config (env):
  SIGNER_TOKEN            shared secret the Command Post must present (Bearer)
  CA_URL                  https://step-ca:9000
  SIGNER_PROVISIONER      constrained provisioner name (operator:* client, short TTL)
  SIGNER_PASS_FILE        provisioner password file (mounted secret)
  CA_ROOT                 /certs/root_ca.crt (returned to the operator as `ca`)
  CERT_TTL                leaf lifetime (default 87600h/10y; matches the CA claims)
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import tempfile

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from .policy import csr_authorized, expected_cn, valid_operator_id


def _cfg(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _normalize_sans(doc: dict) -> list[str]:
    """Flatten a `step certificate inspect --format json` CSR doc's SANs into
    normalized "KIND:value" strings the pure policy can judge. step emits the Go
    x509.CertificateRequest struct (capitalized keys: DNSNames / IPAddresses /
    URIs / EmailAddresses); lowercase variants are kept as a fallback for other
    step versions. The policy refuses everything but a matching email and refuses
    ANY category it does not expect, so an unfamiliar entry can only tighten the
    decision. Value shape does not matter for dNS/IP/URI — mere PRESENCE rejects."""
    out: list[str] = []
    for key, kind in (("DNSNames", "DNS"), ("dns_names", "DNS"),
                      ("IPAddresses", "IP"), ("ip_addresses", "IP"),
                      ("URIs", "URI"), ("uris", "URI"),
                      ("EmailAddresses", "EMAIL"), ("email_addresses", "EMAIL"),
                      ("emails", "EMAIL")):
        for v in (doc.get(key) or []):
            if v:
                out.append(f"{kind}:{v}")
    # A generic typed list, if this step version emits one, e.g. [{"type","value"}].
    for entry in (doc.get("sans") or []):
        if isinstance(entry, dict) and entry.get("value"):
            out.append(f"{(entry.get('type') or 'OTHER').upper()}:{entry['value']}")
        elif isinstance(entry, str) and entry:
            out.append(entry)
    return out


# subjectAltName extension OID — its mere presence means the CSR carries SANs.
_SAN_EXT_OID = "2.5.29.17"


def _has_san_extension(doc: dict) -> bool:
    """True if the CSR carries a subjectAltName extension at all (by OID), whatever
    key names this step version uses for the typed SAN arrays. Lets us FAIL CLOSED:
    if a SAN extension exists but _normalize_sans extracted nothing, the parser
    missed it and we must refuse rather than treat 'no parsed SANs' as 'no SANs'."""
    for key in ("Extensions", "extensions", "ExtraExtensions", "extra_extensions"):
        for ext in (doc.get(key) or []):
            if not isinstance(ext, dict):
                continue
            oid = ext.get("id") or ext.get("Id") or ext.get("oid") or ""
            if isinstance(oid, (list, tuple)):
                oid = ".".join(str(x) for x in oid)
            if str(oid) == _SAN_EXT_OID:
                return True
    return False


def _inspect_csr(csr_path: str):
    """Run `step certificate inspect --format json`, trying WITHOUT --csr first
    (step >=0.30 auto-detects a CSR and rejects the flag) and falling back to WITH
    --csr (older step requires it), so parsing works across step versions."""
    base = ["step", "certificate", "inspect", csr_path, "--format", "json"]
    out = subprocess.run(base, capture_output=True, text=True, timeout=10)
    if out.returncode != 0:
        out = subprocess.run(base + ["--csr"], capture_output=True, text=True, timeout=10)
    return out


def _csr_identity(csr_pem: str) -> tuple[str, list[str]] | None:
    """(cn, normalized_sans) parsed from the CSR, or None if unparseable (fail
    closed — an unreadable CSR is never signed). If a SAN extension is present but
    no typed SANs were extracted, a sentinel SAN is returned so the policy REFUSES
    (never silently allow an unparsed SAN)."""
    with tempfile.NamedTemporaryFile("w", suffix=".csr", delete=False) as fh:
        fh.write(csr_pem)
        csr_path = fh.name
    try:
        out = _inspect_csr(csr_path)
        if out.returncode != 0:
            return None
        doc = json.loads(out.stdout)
        subject = doc.get("Subject") or doc.get("subject") or {}
        # step emits the CN as a LIST ({"common_name": ["operator:carol"]}) since a
        # DN may carry multiple CN attributes; unwrap the first. Tolerate a plain
        # string too (other step versions).
        cn_raw = subject.get("CommonName")
        if cn_raw is None:
            cn_raw = subject.get("common_name")
        if isinstance(cn_raw, list):
            cn = str(cn_raw[0]) if cn_raw else ""
        else:
            cn = str(cn_raw or "")
        sans = _normalize_sans(doc)
        if not sans and _has_san_extension(doc):
            # A SAN extension exists but we normalized nothing -> parser gap. Fail
            # closed: an unknown-kind sentinel the policy is guaranteed to reject.
            sans = ["UNPARSED:san-extension-present"]
        return cn, sans
    except Exception:
        return None
    finally:
        try:
            os.unlink(csr_path)
        except OSError:
            pass


def _sign(csr_pem: str, operator_id: str) -> tuple[str, str] | None:
    """Run `step ca sign` for an already-authorized CSR. Returns (cert_pem, ca_pem)
    or None on any failure. Fails closed if the CA root is missing BEFORE signing,
    so a misconfigured chain never mints an orphan leaf the caller can't complete
    enrollment with."""
    ca_url = _cfg("CA_URL", "https://step-ca:9000")
    provisioner = _cfg("SIGNER_PROVISIONER", "enroll@team")
    pass_file = _cfg("SIGNER_PASS_FILE", "/run/secrets/signer-prov-pass")
    ca_root = _cfg("CA_ROOT", "/certs/root_ca.crt")
    ttl = _cfg("CERT_TTL", "87600h")   # 10y default — long-lived by design; revoke is the kill switch

    # Pre-flight: without the CA root we cannot return a complete {cert, ca}, so do
    # not sign at all (avoids minting a cert the client will reject + a burned token).
    if not os.path.isfile(ca_root):
        return None

    with tempfile.TemporaryDirectory() as d:
        csr_path = os.path.join(d, "op.csr")
        crt_path = os.path.join(d, "op.crt")
        with open(csr_path, "w", encoding="utf-8") as fh:
            fh.write(csr_pem)
        proc = subprocess.run(
            ["step", "ca", "sign", csr_path, crt_path,
             "--ca-url", ca_url,
             "--provisioner", provisioner,
             "--provisioner-password-file", pass_file,
             "--not-after", ttl,
             "--force"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0 or not os.path.isfile(crt_path):
            return None
        with open(crt_path, "r", encoding="utf-8") as fh:
            cert_pem = fh.read()
        with open(ca_root, "r", encoding="utf-8") as fh:
            ca_pem = fh.read()
        if not cert_pem or not ca_pem:
            return None
        return cert_pem, ca_pem


def create_app() -> FastAPI:
    app = FastAPI(title="Hannibal Command Post — CSR signer", version="0.1.0")
    expected_token = _cfg("SIGNER_TOKEN")

    def _authed(authorization: str | None) -> bool:
        if not expected_token:
            # Fail CLOSED: an unset shared secret disables the signer rather than
            # leaving it open — a misconfigured signer must never sign for anyone.
            return False
        prefix = "Bearer "
        presented = authorization[len(prefix):] if (authorization or "").startswith(prefix) else ""
        return bool(presented) and secrets.compare_digest(presented, expected_token)

    @app.post("/sign")
    async def sign(request: Request,
                   authorization: str | None = Header(default=None)) -> JSONResponse:
        if not _authed(authorization):
            raise HTTPException(status_code=401, detail="unauthorized")

        # Boundary: tolerate any malformed/non-object body with a clean 400.
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="body must be JSON")
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="body must be a JSON object")

        csr = body.get("csr")
        operator_id = body.get("operator_id")
        if not isinstance(csr, str) or not csr or not valid_operator_id(operator_id):
            raise HTTPException(status_code=400, detail="csr and valid operator_id required")

        # The CSR must ask for EXACTLY the identity we were told to sign, and carry
        # no server-cert / wildcard / other-operator SANs.
        identity = _csr_identity(csr)
        if identity is None:
            raise HTTPException(status_code=400, detail="unparseable CSR")
        cn, sans = identity
        if not csr_authorized(cn, sans, operator_id):
            raise HTTPException(
                status_code=403,
                detail=f"CSR identity not authorized for {expected_cn(operator_id)!r}")

        signed = _sign(csr, operator_id)
        if signed is None:
            raise HTTPException(status_code=502, detail="signing failed")
        cert_pem, ca_pem = signed
        return JSONResponse({"cert": cert_pem, "ca": ca_pem})

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        # Deliberately reveals nothing about secret configuration state.
        return JSONResponse({"status": "ok"})

    return app


app = create_app()
