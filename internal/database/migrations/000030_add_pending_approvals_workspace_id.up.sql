-- Feature 10 — workspace-scope the pending-approvals list.
--
-- /api/approvals needs the same sandbox|prod workspace filter that
-- /api/agents, /api/policies and /api/audit already honor via the
-- X-Workspace-Kind header. The approval row didn't carry a workspace_id
-- (task #6 deferred it), so HandleApproveAction had to look the agent up at
-- finalize time just to stamp the resolution audit row's workspace. This adds
-- the column so the list endpoint can filter directly.
--
-- Nullable: legacy rows and any future row whose agent can't be resolved stay
-- NULL. The read path COALESCEs to the agent's current workspace, so the
-- filter is correct even before this column is populated on new writes.
--
-- Backfill: inherit each approval's workspace from its agent (agents.workspace_id
-- was itself backfilled to the prod workspace by migration 000015).

ALTER TABLE pending_approvals ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(50);

UPDATE pending_approvals pa
   SET workspace_id = a.workspace_id
  FROM agents a
 WHERE pa.agent_id = a.id
   AND pa.workspace_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_approvals_workspace ON pending_approvals(workspace_id);
