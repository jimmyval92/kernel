DROP INDEX IF EXISTS idx_audit_events_workspace;
DROP INDEX IF EXISTS idx_customer_targets_workspace;
DROP INDEX IF EXISTS idx_policies_workspace;
DROP INDEX IF EXISTS idx_agents_workspace;

ALTER TABLE audit_events     DROP COLUMN IF EXISTS workspace_id;
ALTER TABLE customer_targets DROP COLUMN IF EXISTS workspace_id;
ALTER TABLE policies         DROP COLUMN IF EXISTS workspace_id;
ALTER TABLE agents           DROP COLUMN IF EXISTS workspace_id;

DROP INDEX IF EXISTS idx_workspaces_customer;
DROP TABLE IF EXISTS workspaces;
