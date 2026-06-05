-- Sprint 03 §3 / ADR-0008 — TOTP 2FA, mandatory for admin + operator roles.
--
-- Three pieces of state on every user:
--   totp_secret_encrypted   AES-256-GCM(plaintext) sealed with
--                           KERNEL_INTEGRATIONS_KEY (same key that protects
--                           Slack OAuth tokens). Stored as nonce||ciphertext.
--   totp_enabled            False until enrollment completes (verify-first
--                           -code step). Login flow gates on this column.
--   totp_enrolled_at        Set when totp_enabled flips true. Auditable.
--   totp_required_at        Grace deadline. NULL until the user's first
--                           login under the new policy; set then to NOW + 7d.
--                           After NOW > totp_required_at, login refuses to
--                           issue a JWT until enrollment completes.
--
-- TIMESTAMP is sufficient here — the values are wall-clock for human-facing
-- "X days remaining" math, not chain-canonical. Don't worry about TZ; we
-- normalise via Postgres NOW() on read+write.

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret_encrypted BYTEA;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled          BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_at      TIMESTAMP;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_required_at      TIMESTAMP;

-- Backup codes: 10 per user, bcrypt-hashed, single-use via consumed_at.
-- PK on (user_id, code_hash) — two users can't share a row, and the same
-- hash can't appear twice for the same user (vanishingly improbable but
-- enforced anyway). On regenerate the call site DELETEs the user's rows
-- and inserts a fresh 10; that's why no SERIAL id.
CREATE TABLE IF NOT EXISTS user_backup_codes (
    user_id     VARCHAR(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   BYTEA       NOT NULL,
    used_at     TIMESTAMP,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_user_backup_codes_user_unused
    ON user_backup_codes(user_id) WHERE used_at IS NULL;
