-- Reverse 000041_a2a_delegation_chain.up.sql.
-- parent_audit_id is NOT dropped here — it belongs to 000040 (execution verification).

ALTER TABLE audit_events
  DROP COLUMN IF EXISTS delegation_depth,
  DROP COLUMN IF EXISTS parent_agent_id;
