-- Reverse 000042_agent_topology.up.sql.
DROP INDEX IF EXISTS idx_agents_orchestrator_id;
ALTER TABLE agents
  DROP COLUMN IF EXISTS orchestrator_id,
  DROP COLUMN IF EXISTS is_orchestrator;
