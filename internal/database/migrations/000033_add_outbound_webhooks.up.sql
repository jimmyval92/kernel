-- Sprint 03 §4 — outbound webhooks v1. Two tables:
--
--   webhook_endpoints   per-customer config: URL + HMAC secret + the set of
--                       event types this endpoint is interested in. The
--                       secret is AES-256-GCM-sealed with KERNEL_INTEGRATIONS
--                       _KEY (same key that protects Slack OAuth tokens +
--                       TOTP secrets — single key, well-understood blast
--                       radius). Storage shape: nonce || ciphertext in a
--                       single BYTEA. Decryption happens only at send time.
--
--   webhook_deliveries  one row per (event × endpoint) — the delivery
--                       attempt + history. The async worker polls this
--                       table for rows that need a (next) attempt;
--                       successful 2xx flips delivered_at, permanent 4xx /
--                       backoff-exhausted 5xx flips failed_permanently_at.
--                       Either terminal column being non-NULL means the
--                       worker skips the row going forward. last_response_
--                       body is capped at 2KB by the worker — we don't want
--                       a chatty 500-page-error-body to blow up the table.

CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id                    UUID PRIMARY KEY,
    customer_id           VARCHAR(50) NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    url                   TEXT NOT NULL,
    secret_encrypted      BYTEA NOT NULL,
    enabled_event_types   TEXT[] NOT NULL DEFAULT '{}',
    enabled               BOOLEAN NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_customer
    ON webhook_endpoints(customer_id) WHERE enabled = TRUE;

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id                    UUID PRIMARY KEY,
    endpoint_id           UUID NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
    event_type            VARCHAR(64) NOT NULL,
    event_id              UUID NOT NULL,
    payload               JSONB NOT NULL,
    attempt_count         INT NOT NULL DEFAULT 0,
    last_attempt_at       TIMESTAMP,
    last_response_status  INT,
    last_response_body    TEXT,
    delivered_at          TIMESTAMP,
    failed_permanently_at TIMESTAMP,
    created_at            TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- Worker hot-path index: needs to find rows that are still in-flight
-- (no terminal column set). Partial index keeps it small.
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_pending
    ON webhook_deliveries(endpoint_id, last_attempt_at)
    WHERE delivered_at IS NULL AND failed_permanently_at IS NULL;
-- History view (GET /api/webhooks/{id}/deliveries) wants newest-first per endpoint.
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_endpoint_created
    ON webhook_deliveries(endpoint_id, created_at DESC);
