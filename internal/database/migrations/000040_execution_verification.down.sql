-- Reverse 000040_execution_verification.up.sql.

DROP INDEX IF EXISTS idx_audit_events_approved_fingerprint;
DROP INDEX IF EXISTS idx_audit_events_parent_audit_id;

ALTER TABLE audit_events
  DROP COLUMN IF EXISTS parent_audit_id,
  DROP COLUMN IF EXISTS fingerprint_inputs,
  DROP COLUMN IF EXISTS approved_fingerprint;

ALTER TABLE customers
  DROP COLUMN IF EXISTS execution_verification_enabled;
