-- Sprint 03 §5 — per-user notification preferences across 4 channels.
--
-- Today every customer admin gets every event on every wired channel. Customers
-- want per-user routing: "Slack me on tamper-detected, email me on HITL pending,
-- nothing on HITL resolved." This table is the (user, event_type, channel)
-- matrix that gates the fan-out.
--
-- The default is ENABLED (opt-out, not opt-in). Two reasons:
--
--   1. Security-critical events MUST default to delivered. A new user who
--      hasn't yet opened the preferences UI should still get tamper-detected
--      alerts; opt-in would silently swallow these for every fresh user.
--   2. The "missing row = enabled" model means the matrix doesn't have to
--      be pre-populated at user creation. Any (user, event, channel) that
--      hasn't been explicitly disabled is on. The PreferenceResolver in Go
--      enforces this with `COALESCE(enabled, TRUE)`.
--
-- The `tamper_detected` event ignores the stored flag entirely — see
-- `internal/notification/preferences.go::ShouldSend`. We store the row
-- (customers can still toggle it in the UI, and the resolver writes the
-- intent for forensic audit), but the resolver floors the answer to true
-- regardless of the stored value. PSE gate: "verify tamper-detected can
-- NOT be disabled below the per-user level."
--
-- Channels: email, slack, webhook, in_app. The webhook channel is stored
-- for v2 (per-user webhook routing); v1 still dispatches at the
-- customer-endpoint level so the per-user flag is read by the resolver
-- but the trigger sites for outbound webhooks treat it as a "future
-- per-user gate."
--
-- Tenant scoping is via user_id → users.customer_id. The endpoint handler
-- always derives user_id from the JWT claim and NEVER reads it from the
-- request body, so cross-tenant writes are structurally impossible at the
-- API layer. The ON DELETE CASCADE makes deletion of a user transitively
-- wipe their prefs without leaving orphan rows.

CREATE TABLE IF NOT EXISTS notification_preferences (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     VARCHAR(50)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type  VARCHAR(64)  NOT NULL,
    channel     VARCHAR(16)  NOT NULL CHECK (channel IN ('email', 'slack', 'webhook', 'in_app')),
    enabled     BOOLEAN      NOT NULL DEFAULT TRUE,
    updated_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (user_id, event_type, channel)
);

-- The hot path is "for user U, what's enabled for event E on channel C" —
-- one row at most by the UNIQUE constraint. The composite index doubles as
-- the uniqueness constraint's backing structure, so the dispatcher can
-- query without a separate index lookup.

-- Per-user matrix lookup (the GET endpoint reads the full set for the
-- caller's user_id) gets a covering index keyed on user_id alone.
CREATE INDEX IF NOT EXISTS idx_notif_prefs_user
    ON notification_preferences (user_id);
