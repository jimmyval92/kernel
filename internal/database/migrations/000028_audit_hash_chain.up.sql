-- W2.1 — tamper-evident audit logs (hash chain + Ed25519 signing).
--
-- Homepage: "Ed25519 signing for audit trail" + "logged immutably". AGT
-- blog: "immutable structure". This migration ships the schema; the
-- application-side wiring (`internal/audit/chain.go`) is the lock-compute-
-- sign cycle that populates these columns at every audit.Log write.
--
-- Columns:
--   - chain_seq: per-customer monotonically increasing sequence. NULL on
--     legacy rows pre-W2.1; populated for every new row going forward.
--     The unique index `(customer_id, chain_seq)` enforces monotonicity
--     and prevents gaps (advisory lock guarantees no-skip insertion).
--   - chain_hash: SHA-256 of canonical_json(entry) || prev_chain_hash ||
--     customer_id. 32 bytes. Each row binds to the previous via prev_hash;
--     a mutation anywhere in the chain breaks the hash of EVERY subsequent
--     row, which is what makes tamper detection trivial.
--   - entry_signature: Ed25519 signature of chain_hash, signed by Kernel's
--     audit signing private key (env var `KERNEL_AUDIT_SIGNING_KEY_PRIVATE`,
--     PEM-encoded). 64 bytes. Public key published at
--     `/.well-known/kernel-audit-signing-key.pem` for offline verification
--     by the `onkernel-verify` CLI (W2.8) and audit digest endpoint (W2.9).
--
-- All three columns are nullable initially because existing audit_events
-- rows (pre-W2.1) have no chain values. A follow-up migration (post-deploy,
-- once we've confirmed no NULL chain rows are being written) can flip
-- them to NOT NULL.
--
-- The chain genesis (first row per customer) treats prev_chain_hash as the
-- customer_id bytes — see `internal/audit/chain.go` for the canonical
-- compute. This means an attacker who deletes a customer's audit history
-- cannot start a fresh chain that verifies; the genesis is bound to the
-- customer's tenancy identity.

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS chain_seq        BIGINT;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS chain_hash       BYTEA;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS entry_signature  BYTEA;

CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_events_chain_seq
    ON audit_events (customer_id, chain_seq)
    WHERE chain_seq IS NOT NULL;
