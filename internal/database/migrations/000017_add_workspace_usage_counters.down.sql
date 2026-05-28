ALTER TABLE workspaces DROP COLUMN IF EXISTS ai_drafts_period_started_at;
ALTER TABLE workspaces DROP COLUMN IF EXISTS ai_drafts_used_this_period;
ALTER TABLE workspaces DROP COLUMN IF EXISTS actions_period_started_at;
ALTER TABLE workspaces DROP COLUMN IF EXISTS actions_used_this_period;
