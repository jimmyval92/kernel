-- Sprint 03 §2 (final wire) — trusted_devices for the new-device-login email
-- trigger. Each row pins (user, fingerprint) so a return visit from the same
-- device suppresses the security alert, and a fresh device (new UA / new
-- country / new IP range, depending on what goes into the fingerprint hash)
-- fires the SendNewDeviceLogin email exactly once at first sight.
--
-- The fingerprint format is opaque to SQL: 64-char lowercase hex, SHA-256 of
-- (user_agent || "\n" || accept_language || "\n" || ip_or_xff). Hashing
-- happens in internal/auth/trusted_device.go so this table never sees the
-- raw signals — the schema below is intentionally PII-free.
--
-- The `(user_id, fingerprint)` composite unique constraint is what makes
-- the trigger correctly idempotent across concurrent logins: a returning
-- device upserts last_seen_at, a new device INSERTs (and fires the email);
-- two simultaneous logins from a fresh device collapse to one row via
-- ON CONFLICT DO UPDATE, so at most one email goes out per (user, device).

CREATE TABLE IF NOT EXISTS trusted_devices (
    id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         VARCHAR(50)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fingerprint     VARCHAR(64)  NOT NULL,
    first_seen_at   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (user_id, fingerprint)
);

-- Per-user lookup is the hot path (every successful login does one read
-- against this index). user_id alone is enough because the row count per
-- user is small (< 10 devices for almost every user; the suspended-account
-- query path also benefits from this index).
CREATE INDEX IF NOT EXISTS idx_trusted_devices_user
    ON trusted_devices (user_id);
