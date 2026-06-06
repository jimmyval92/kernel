-- Sprint 03 §2 / ADR-0007 — auth tokens for the email verification +
-- password-reset trigger wires. Kept separate from 000034 (email_log) so the
-- delivery-audit infra stays untangled from the auth-token persistence.
--
-- Token-shape decisions (PSE 2026-06-04):
--   * 32-byte hex tokens, generated with crypto/rand.
--   * Stored as SHA-256 hashes — NOT bcrypt. Bcrypt's slow-by-design property
--     defends a low-entropy secret (password); these tokens are
--     cryptographically random and unguessable, so a fast hash is correct
--     and avoids a 100ms login-latency spike per verification.
--   * Single-use via consumed_at — the FE flips it on successful confirm.
--   * Expiry: verification = 24h (one-time onboarding flow); password reset
--     = 1h (shorter because the reset endpoint is more sensitive).

ALTER TABLE users ADD COLUMN IF NOT EXISTS verify_token_hash         BYTEA;
ALTER TABLE users ADD COLUMN IF NOT EXISTS verify_token_expires_at   TIMESTAMP;
ALTER TABLE users ADD COLUMN IF NOT EXISTS verify_token_consumed_at  TIMESTAMP;

-- Password reset uses a SIDE TABLE rather than columns on users so we can
-- (a) rate-limit at the email level (3 per email per hour, 60s cooldown —
-- the table IS the ledger) and (b) keep historical attempts visible to ops
-- for a brute-force investigation.
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_hash  BYTEA PRIMARY KEY,
    user_id     VARCHAR(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email       VARCHAR(255) NOT NULL,
    expires_at  TIMESTAMP NOT NULL,
    consumed_at TIMESTAMP,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_password_reset_email_created
    ON password_reset_tokens(email, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_password_reset_user
    ON password_reset_tokens(user_id);
