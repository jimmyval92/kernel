-- Down migration for Sprint 03 §6 agent.scopes.
DROP INDEX IF EXISTS idx_agents_scopes;
ALTER TABLE agents DROP COLUMN IF EXISTS scopes;
