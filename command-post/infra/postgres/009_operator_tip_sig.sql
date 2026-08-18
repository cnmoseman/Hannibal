-- Per-operator batch-TIP SIGNATURES (Phase 2). At POST /v1/audit an operator MAY sign
-- the tip commitment of the batch it pushes with its mTLS PRIVATE KEY (the same leaf
-- step-ca issued for the handshake). The CP verifies that signature against the
-- presenting, already-trust-checked leaf public key (core.audit_sig) and stores it here
-- so the Audit-tab badge can RE-VERIFY it after the request, against the persisted SPKI.
--
-- WHAT A ROW PROVES: only the holder of the operator key could produce a signature that
-- verifies against the operator leaf, so a stored+valid signature is proof of ORIGIN — a
-- root-CP attacker who recomputes a fresh (keyless) chain cannot forge one. It does NOT
-- prove the operator's LOCAL log was honest before signing, and a compromised operator
-- key can sign its own doctored chain.
--
-- KEYED (engagement_id, operator_id, seq): seq is the batch tip's chain index (dense per
-- operator, matching operator_audit). entry_hash is the tip the signature covers; the
-- badge re-verifies canonical_tip_message(engagement, operator, seq, entry_hash) against
-- signer_spki_b64. MAX(seq) here is the per-operator SIGNED HIGH-WATER MARK: an operator
-- that once signed but later advances its chain with no signature at the new tip is a
-- silent-strip DOWNGRADE and the badge must never read plain VERIFIED for it.

BEGIN;

CREATE TABLE IF NOT EXISTS operator_tip_sig (
    engagement_id    TEXT NOT NULL,
    operator_id      TEXT NOT NULL,
    seq              BIGINT NOT NULL,             -- batch tip's chain index (dense per operator)
    entry_hash       TEXT NOT NULL,               -- the tip commitment the signature covers
    alg              TEXT NOT NULL DEFAULT '',    -- advisory label (verifier auto-detects the scheme)
    sig_b64          TEXT NOT NULL,               -- base64 signature over canonical_tip_message
    signer_spki_b64  TEXT NOT NULL DEFAULT '',    -- signer leaf SPKI (DER, b64) for post-request re-verify
    received_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, operator_id, seq)
);

-- Read path (badge) looks up an engagement's signatures, then per operator + tip seq.
CREATE INDEX IF NOT EXISTS ix_operator_tip_sig_engagement
    ON operator_tip_sig (engagement_id);

COMMIT;
