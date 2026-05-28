-- Workspaces (sandbox + prod) per customer.
--
-- Pricing spec §2.5: workspace_id columns are added NULLABLE here; a follow-up
-- migration (after this lands and bakes one deploy cycle) flips them to NOT
-- NULL. Until then, application code defensively creates a workspace on every
-- customer insert so the column is reliably populated for new rows.
--
-- IDs use VARCHAR(50) to match the rest of the schema (id columns are VARCHAR,
-- not UUID, throughout this codebase). The backfill picks deterministic ids of
-- the form '<customer_id>-sandbox' / '<customer_id>-prod' so admin queries can
-- predict them without a join.

CREATE TABLE IF NOT EXISTS workspaces (
    id          VARCHAR(50) PRIMARY KEY,
    customer_id VARCHAR(50) NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    kind        VARCHAR(16) NOT NULL CHECK (kind IN ('sandbox', 'prod')),
    active      BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (customer_id, kind)
);

CREATE INDEX IF NOT EXISTS idx_workspaces_customer ON workspaces(customer_id);

ALTER TABLE agents           ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(50) REFERENCES workspaces(id);
ALTER TABLE policies         ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(50) REFERENCES workspaces(id);
ALTER TABLE customer_targets ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(50) REFERENCES workspaces(id);
ALTER TABLE audit_events     ADD COLUMN IF NOT EXISTS workspace_id VARCHAR(50) REFERENCES workspaces(id);

CREATE INDEX IF NOT EXISTS idx_agents_workspace           ON agents(workspace_id);
CREATE INDEX IF NOT EXISTS idx_policies_workspace         ON policies(workspace_id);
CREATE INDEX IF NOT EXISTS idx_customer_targets_workspace ON customer_targets(workspace_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_workspace     ON audit_events(workspace_id);

-- Backfill: create sandbox + prod workspaces for every existing customer,
-- then point each customer's existing agents/policies/targets/audit rows at
-- the prod workspace. customer_id on audit_events is nullable (cross-customer
-- system events), so the join filters those out — they stay workspace_id NULL.
INSERT INTO workspaces (id, customer_id, kind)
SELECT id || '-sandbox', id, 'sandbox' FROM customers
ON CONFLICT (customer_id, kind) DO NOTHING;

INSERT INTO workspaces (id, customer_id, kind)
SELECT id || '-prod', id, 'prod' FROM customers
ON CONFLICT (customer_id, kind) DO NOTHING;

UPDATE agents           SET workspace_id = (SELECT id FROM workspaces w WHERE w.customer_id = agents.customer_id AND w.kind = 'prod')           WHERE agents.workspace_id IS NULL AND agents.customer_id IS NOT NULL;
UPDATE policies         SET workspace_id = (SELECT id FROM workspaces w WHERE w.customer_id = policies.customer_id AND w.kind = 'prod')         WHERE policies.workspace_id IS NULL AND policies.customer_id IS NOT NULL;
UPDATE customer_targets SET workspace_id = (SELECT id FROM workspaces w WHERE w.customer_id = customer_targets.customer_id AND w.kind = 'prod') WHERE customer_targets.workspace_id IS NULL;
UPDATE audit_events     SET workspace_id = (SELECT id FROM workspaces w WHERE w.customer_id = audit_events.customer_id AND w.kind = 'prod')     WHERE audit_events.workspace_id IS NULL AND audit_events.customer_id IS NOT NULL;
