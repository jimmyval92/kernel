-- A2A delegation chain (demo-grade) — Sprint 04 W4.2.
-- Implements kernel-docs/engineering/specs/a2a-delegation-chain-demo-v1.md §1.1.
--
-- parent_audit_id already shipped in 000040 (execution verification) as
-- VARCHAR(50) — it links a child audit row to its parent decision and is
-- chain-covered (CanonicalEntryJSON, omitempty) + read-exposed. A2A reuses it.
-- This migration adds the two remaining delegation columns:
--
--   parent_agent_id  : the agent that owns the parent decision (the delegator).
--                      VARCHAR(50) to match agents.id (NOT the spec's UUID —
--                      agents.id is VARCHAR(50)).
--   delegation_depth : 0 for a root action; child = parent.delegation_depth + 1.
--                      Bounds DoS/loop risk before topology detection exists.
--
-- FK has NO cascade: parent pruning (Sandbox 7-day retention) leaves the FK
-- dangling deliberately — each row is per-row signed, so chain integrity holds
-- even when the parent is gone; the dashboard renders "parent expired".

ALTER TABLE audit_events
  ADD COLUMN IF NOT EXISTS parent_agent_id  VARCHAR(50) REFERENCES agents(id),
  ADD COLUMN IF NOT EXISTS delegation_depth INTEGER NOT NULL DEFAULT 0;
