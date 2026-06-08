-- Sprint 03 §6 — SIEM JSONL audit stream.
--
-- Adds the `scopes` column to the agents table so API keys can be issued
-- with reduced privileges. Existing keys grandfather to `{full_access}` —
-- back-compat for every integration that pre-dates this migration.
--
-- Scope vocabulary (v1):
--   full_access  → behaves exactly as keys did before this migration. The
--                  default; minted automatically for every existing row
--                  (DEFAULT clause below) and for any /api/agents/register
--                  POST that omits the scopes field.
--   audit:read   → grants read-only access to the audit stream endpoint
--                  (GET /api/audit/stream). Does NOT grant /v1/agent-action
--                  or any other hot-path surface. Designed for log-shipper
--                  credentials customers point at the stream from a SIEM.
--
-- NOT NULL DEFAULT '{full_access}' so a forgotten INSERT path can't land a
-- key with empty scopes. The pq.Array(nil) lesson from §4 applies: Go
-- writers must nil-coalesce to []string{"full_access"} before binding.
ALTER TABLE agents
  ADD COLUMN scopes TEXT[] NOT NULL DEFAULT '{full_access}';

-- GIN index for future "which keys have scope X" operational queries; the
-- stream handler itself checks scopes on the already-loaded Agent struct.
CREATE INDEX IF NOT EXISTS idx_agents_scopes ON agents USING GIN (scopes);
