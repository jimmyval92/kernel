-- Customer integrations registry. Shared table for outbound notification +
-- export integrations the customer connects via OAuth or manual config.
-- v1 consumer: W1.9 Slack approval routing for REQUIRE_HUMAN verdicts.
-- Future consumers: D1 SIEM (Datadog / Splunk HEC / syslog-CEF), D4 SOAR
-- (Jira / PagerDuty). Spec: kernel-docs/engineering/master-roadmap.md §2 W1.9.
--
-- Routing model for Slack is customer-wide, not per-policy. See ADR-0001
-- at kernel-docs/engineering/adr/0001-slack-routing-customer-wide-v1.md.
--
-- ID convention: VARCHAR(50) primary keys + app-side `uuid.New().String()`
-- generation, matching the rest of the schema (customers, workspaces, agents,
-- policies, audit_events, customer_targets). NOT the `UUID DEFAULT
-- gen_random_uuid()` shape shown in the master-roadmap §2 W1.9 SQL snippet —
-- that snippet is illustrative; codebase convention wins.
--
-- config_json shape per kind (validated by `internal/integration/*` loaders,
-- not at the SQL boundary):
--   slack: { bot_token_ciphertext, bot_token_nonce, team_id, team_name,
--            default_channel_id, default_channel_name, authed_user_id,
--            scopes[] }
--   webhook / datadog / splunk_hec / syslog_cef / jira / pagerduty: TBD.

CREATE TABLE IF NOT EXISTS customer_integrations (
    id           VARCHAR(50) PRIMARY KEY,
    customer_id  VARCHAR(50) NOT NULL REFERENCES customers(id)  ON DELETE CASCADE,
    workspace_id VARCHAR(50)          REFERENCES workspaces(id),
    kind         VARCHAR(32) NOT NULL CHECK (kind IN (
                    'slack','webhook','datadog','splunk_hec',
                    'syslog_cef','jira','pagerduty'
                 )),
    config_json  JSONB       NOT NULL,
    enabled      BOOLEAN     NOT NULL DEFAULT true,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Hot-path lookup: on every REQUIRE_HUMAN verdict, dispatch goroutine asks
-- "does customer X have an enabled Slack integration?". This partial index
-- serves (customer_id, kind) point-lookups in O(log n) and stays small by
-- excluding disabled rows.
CREATE INDEX IF NOT EXISTS idx_customer_integrations_lookup
    ON customer_integrations (customer_id, kind)
    WHERE enabled = true;
