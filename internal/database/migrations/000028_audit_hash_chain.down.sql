DROP INDEX IF EXISTS idx_audit_events_chain_seq;
ALTER TABLE audit_events DROP COLUMN IF EXISTS entry_signature;
ALTER TABLE audit_events DROP COLUMN IF EXISTS chain_hash;
ALTER TABLE audit_events DROP COLUMN IF EXISTS chain_seq;
