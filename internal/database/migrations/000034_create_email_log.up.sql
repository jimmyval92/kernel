-- Sprint 03 §2 — transactional emails (Postmark). The email_log records every
-- send ATTEMPT (success and failure) so we can audit deliverability, surface
-- bounces in the dashboard, and prove an alert was emitted when a tamper-
-- detection event fired. Kept OUT of the audit hash chain — emails are an
-- external alert channel; chain integrity is unchanged (ADR-0007).
--
-- Columns:
--   id                   — UUID per attempt (independent of Postmark's message id).
--   customer_id          — scoping for the dashboard list view; NULL for events
--                          that aren't customer-scoped (e.g. a verification email
--                          for a brand-new user whose customer is still pending).
--   user_id              — optional; the User.ID for user-scoped events.
--   event_type           — one of: verification | password_reset | hitl_pending
--                          | hitl_resolved | new_device_login | tamper_detected.
--   recipient            — the destination email address (already validated as
--                          a value we own; never raw user input).
--   status               — sent | failed | skipped (skipped = no provider
--                          configured; we still log so deliverability is
--                          honestly auditable).
--   sent_at              — TIMESTAMP when the Postmark API returned 200; NULL on failure.
--   error_text           — short failure summary on the failed path (truncated).
--   postmark_message_id  — Postmark's MessageID; useful for bounce-webhook
--                          correlation later.
--   created_at           — when the attempt was logged.

CREATE TABLE IF NOT EXISTS email_log (
    id                  VARCHAR(50) PRIMARY KEY,
    customer_id         VARCHAR(50),
    user_id             VARCHAR(50),
    event_type          VARCHAR(40) NOT NULL,
    recipient           VARCHAR(255) NOT NULL,
    status              VARCHAR(20) NOT NULL,
    sent_at             TIMESTAMP,
    error_text          TEXT,
    postmark_message_id VARCHAR(80),
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_email_log_customer ON email_log(customer_id);
CREATE INDEX IF NOT EXISTS idx_email_log_event_type ON email_log(event_type);
CREATE INDEX IF NOT EXISTS idx_email_log_created_at ON email_log(created_at);
