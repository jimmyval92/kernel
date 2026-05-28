DROP INDEX IF EXISTS idx_audit_events_regulatory_anchor;
ALTER TABLE audit_events DROP COLUMN IF EXISTS regulatory_anchor;
ALTER TABLE policies     DROP COLUMN IF EXISTS regulatory_refs;
