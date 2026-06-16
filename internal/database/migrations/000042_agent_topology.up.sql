-- A2A static topology declaration (Hugo GTM ask, 2026-06-15).
--
-- These two columns are the DECLARED hierarchy an A2A customer sets at agent
-- registration. They complement — they do NOT replace — the runtime delegation
-- evidence on audit_events (parent_audit_id / parent_agent_id / delegation_depth),
-- which records what actually happened per-decision. The static declaration
-- drives the Agent Registry topology view + the "is this delegation expected?"
-- scope checks.
--
--   is_orchestrator : the agent is an orchestrator (delegates to others).
--   orchestrator_id : for a child agent, the orchestrator it acts under.
--
-- Standalone agents leave both empty/false. orchestrator_id is a SOFT reference
-- (no FK) on purpose: an orchestrator may be registered after its children, and
-- we don't want registration order to fail a write. App-layer validation can
-- check existence when it matters.

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS is_orchestrator BOOLEAN     NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS orchestrator_id VARCHAR(50);

CREATE INDEX IF NOT EXISTS idx_agents_orchestrator_id
  ON agents (orchestrator_id)
  WHERE orchestrator_id IS NOT NULL;
