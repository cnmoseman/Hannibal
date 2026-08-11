"""Team Server CLIENT — push this Hannibal's findings up to a remote Command Post.

This instance is a client: it reads its own findings + command log and pushes them
over mTLS to a central Command Post (a separate service). It does NOT host a hub or
manage operators. See client.py (mTLS transport), wire.py (fingerprint/idempotency
parity with the CP), sync.py (orchestration)."""
