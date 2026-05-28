DROP INDEX IF EXISTS idx_approvals_workspace;
ALTER TABLE pending_approvals DROP COLUMN IF EXISTS workspace_id;
