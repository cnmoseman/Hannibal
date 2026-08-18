"""Phase-2 batch-tip signing — the operator's mTLS key anchors its own audit chain.

Phase 1 (``core.audit_mirror``) mirrors both chains off-box so an on-box attacker can
neither truncate nor rewrite what the Command Post RECEIVED. It does NOT prove the
operator's LOCAL log was honest before push, and a root-CP attacker can still FORGE new
operator entries (the CP can recompute a whole self-consistent chain — the chain is
keyless). Phase 2 closes that: when the Hannibal Client builds an audit batch it SIGNS
the batch's tip commitment with the operator's mTLS PRIVATE KEY (the same leaf step-ca
issued for the mTLS handshake). The CP verifies that signature against the presenting,
already-trust-checked leaf public key and stores it so the badge can RE-VERIFY later.

WHAT IT PROVES. Only the holder of the operator private key could produce a signature
that verifies against the operator's leaf public key, so a signed tip is proof of ORIGIN:
a root-CP attacker who recomputes a fresh chain CANNOT forge a valid tip signature (it
lacks the key). WHAT IT DOES NOT PROVE. It does not prove the operator's local log was
honest BEFORE it was signed, and a compromised operator KEY can sign a doctored log of
its own chain. Phase 2 is per-operator-chain only; the CP's own keyless management log
has no operator key and is out of scope.

The tip's ``entry_hash`` transitively commits to every entry in the batch via the
``prev_hash`` chain, so signing (engagement_id, operator_id, tip.seq, tip.entry_hash)
covers the whole batch. The message is domain-separated and bound to identity+content so
a signature cannot be lifted onto another operator / engagement / chain.

PURE-STDLIB IMPORT: the canonical-message builder is stdlib only; ``cryptography`` is
imported lazily inside the sign/verify helpers (matching ``core.audit_spool`` /
``s3_sink``), so importing this module never requires the wheel.
"""

from __future__ import annotations

import base64
import json

# Domain-separation tag: distinguishes an audit-tip signature from any other use of the
# operator key (e.g. the TLS handshake), and versions the message shape. Bump the suffix
# if the canonical message ever changes so an old signature can never verify under new
# rules.
TIP_DOMAIN_TAG = b"hannibal-audit-tip-v1"

# Algorithm tags stored/transmitted alongside a signature. The verifier AUTO-DETECTS the
# scheme from the public-key type, so these are advisory labels (and a forward-compat hook
# if step-ca ever switches the leaf key type).
ALG_ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
ALG_RSA_PKCS1_SHA256 = "rsa-pkcs1-sha256"


def canonical_tip_message(engagement_id: str, operator_id: str, seq: int,
                          entry_hash: str) -> bytes:
    """The exact bytes both the HC signer and the CP verifier sign/verify for one batch
    tip. Domain-tag + canonical JSON (sorted keys, tight separators) over the identity +
    content fields, so it is byte-stable across runs and unambiguous (JSON escapes any
    delimiter that could appear in a free-text engagement_id). Binding operator_id AND
    engagement_id AND (seq, entry_hash) stops a signature being replayed/transplanted onto
    another operator, engagement, or a different point in the chain."""
    body = json.dumps(
        {
            "engagement_id": engagement_id,
            "operator_id": operator_id,
            "seq": int(seq),
            "entry_hash": entry_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return TIP_DOMAIN_TAG + b"|" + body.encode("utf-8")


# --------------------------------------------------------------------------- #
# Crypto helpers (lazy-import cryptography). ECDSA-P256/SHA-256 is what step-ca issues
# today (see enroll.py / mint-operator.sh); RSA/PKCS1v15-SHA256 is auto-detected too so a
# future key-type change does not silently break signing or verification.
# --------------------------------------------------------------------------- #
def _crypto():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.x509 import load_pem_x509_certificate
    return hashes, serialization, ec, padding, rsa, load_pem_x509_certificate


def _alg_for_public_key(pub, ec, rsa) -> str:
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return ALG_ECDSA_P256_SHA256
    if isinstance(pub, rsa.RSAPublicKey):
        return ALG_RSA_PKCS1_SHA256
    raise ValueError(f"unsupported operator key type: {type(pub).__name__}")


def sign_tip(private_key_pem: bytes, message: bytes) -> tuple[str, str]:
    """Sign ``message`` with the operator's PEM private key. Returns (alg, signature_b64).
    Auto-detects ECDSA vs RSA from the loaded key. Raises on an unsupported key type or a
    malformed PEM — the caller (HC push) treats any raise as "sign unavailable" and pushes
    unsigned (best-effort), never failing the push."""
    hashes, serialization, ec, padding, rsa, _load_cert = _crypto()
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    pub = key.public_key()
    alg = _alg_for_public_key(pub, ec, rsa)
    if alg == ALG_ECDSA_P256_SHA256:
        sig = key.sign(message, ec.ECDSA(hashes.SHA256()))
    else:
        sig = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return alg, base64.b64encode(sig).decode("ascii")


def leaf_spki_b64(cert_pem: bytes) -> tuple[str, str]:
    """Extract (alg, SubjectPublicKeyInfo-DER base64) from a leaf cert PEM. The SPKI is
    what the CP persists so it can RE-VERIFY the signature after the request, when the
    presented cert is gone. alg is the auto-detected scheme of that key."""
    hashes, serialization, ec, padding, rsa, load_cert = _crypto()
    cert = load_cert(cert_pem)
    pub = cert.public_key()
    alg = _alg_for_public_key(pub, ec, rsa)
    der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return alg, base64.b64encode(der).decode("ascii")


def _verify(pub, message: bytes, signature: bytes) -> bool:
    hashes, _serialization, ec, padding, rsa, _load_cert = _crypto()
    from cryptography.exceptions import InvalidSignature
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
        return True
    except InvalidSignature:
        return False
    except Exception:
        # A malformed signature/key must never 500 the verify path — treat as invalid.
        return False


def verify_tip_with_cert_pem(cert_pem: bytes, message: bytes,
                             signature_b64: str) -> bool:
    """Verify a tip signature against the presenting leaf cert's public key. Used at INGEST
    — the key comes from the mTLS-presented, already-trust-checked cert, NEVER the body."""
    try:
        _hashes, _ser, _ec, _pad, _rsa, load_cert = _crypto()
        cert = load_cert(cert_pem)
        return _verify(cert.public_key(), message, base64.b64decode(signature_b64))
    except Exception:
        return False


def verify_tip_with_spki_b64(spki_b64: str, message: bytes,
                             signature_b64: str) -> bool:
    """Verify a tip signature against a persisted SPKI (SubjectPublicKeyInfo DER, base64).
    Used at RE-VERIFY time by the badge/read path, when the presented cert is long gone."""
    try:
        _hashes, serialization, _ec, _pad, _rsa, _load_cert = _crypto()
        pub = serialization.load_der_public_key(base64.b64decode(spki_b64))
        return _verify(pub, message, base64.b64decode(signature_b64))
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Phase-2 trust-anchor CA chaining (H1). A tip signature is only "origin proven" if the
# key it verifies against belongs to a leaf that step-ca ISSUED. The off-box identity
# record carries the leaf PEM; the badge re-verify chains it to a PINNED step-ca root
# bundle here, so a PutObject-only attacker who plants a self-generated identity object
# (their own keypair, a single version) is rejected — they hold no step-ca leaf and
# cannot mint one. cryptography stays lazy-imported (matching the rest of this module).
# --------------------------------------------------------------------------- #
def _load_certs(pem_bundle: bytes) -> list:
    """Parse zero-or-more concatenated PEM certificates (a leaf+chain, or a multi-cert
    root store). Returns [] on empty/unparseable input."""
    if not pem_bundle:
        return []
    _h, _s, _ec, _pad, _rsa, load_cert = _crypto()
    try:  # cryptography >= 39 ships the plural loader
        from cryptography.x509 import load_pem_x509_certificates
        return list(load_pem_x509_certificates(pem_bundle))
    except Exception:
        pass
    marker = b"-----BEGIN CERTIFICATE-----"
    out = []
    for block in pem_bundle.split(marker)[1:]:
        try:
            out.append(load_cert(marker + block))
        except Exception:
            continue
    return out


def leaf_fingerprint_sha256(leaf_pem: bytes) -> str:
    """Lower-hex sha256 over the FIRST cert's DER — the same identity
    mtls._fingerprint_from_pem derives — so an identity record's ``fingerprint`` can be
    bound to the leaf it claims to describe. Empty string if unparseable."""
    import hashlib
    _h, serialization, _ec, _pad, _rsa, _load = _crypto()
    certs = _load_certs(leaf_pem)
    if not certs:
        return ""
    try:
        return hashlib.sha256(
            certs[0].public_bytes(serialization.Encoding.DER)).hexdigest()
    except Exception:
        return ""


def _cert_signed_by(child, issuer) -> bool:
    """True if ``issuer``'s public key verifies ``child``'s certificate signature (one
    hop). Fails closed on any error or unsupported key type."""
    hashes, _s, ec, padding, rsa, _load = _crypto()
    from cryptography.exceptions import InvalidSignature
    pub = issuer.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes,
                       ec.ECDSA(child.signature_hash_algorithm))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes,
                       padding.PKCS1v15(), child.signature_hash_algorithm)
        else:
            return False
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def leaf_chains_to_roots(leaf_pem: bytes, roots_pem: bytes,
                         chain_pem: bytes = b"") -> bool:
    """True iff the leaf in ``leaf_pem`` chains — by verified signatures — up to a PINNED
    trust anchor in ``roots_pem``. Intermediates may be supplied in ``chain_pem`` (the
    signer's returned CA chain); they are UNTRUSTED path material — only a path that
    ultimately anchors at a pinned root is accepted, so an attacker-supplied fake
    intermediate/root cannot help unless it truly chains to the real step-ca key (which it
    cannot, absent the CA private key). Returns False on any parse error or an
    unanchored/incomplete path (fail closed).

    DELIBERATELY does NOT enforce certificate validity WINDOWS. This proves ISSUANCE (the
    leaf was signed by the pinned step-ca), not current validity: operator leaves are short-
    lived (~24h), but an audit tip signature made while the leaf was valid must keep
    verifying long after the leaf expires — the SIGNATURE is the evidence, not the cert's
    clock. Enforcing not_valid_after here would flip an honestly-signed historical tip to a
    false tamper alarm the moment the signer's leaf rotated."""
    roots = _load_certs(roots_pem)
    presented = _load_certs(leaf_pem)
    if not roots or not presented:
        return False
    leaf = presented[0]
    pool = presented[1:] + _load_certs(chain_pem)  # candidate intermediates (untrusted)
    node = leaf
    for _ in range(8):  # bounded path length
        anchor = next((r for r in roots
                       if r.subject == node.issuer and _cert_signed_by(node, r)), None)
        if anchor is not None:
            return True
        inter = next((c for c in pool
                      if c.subject == node.issuer and _cert_signed_by(node, c)), None)
        if inter is None:
            return False
        node = inter
    return False
