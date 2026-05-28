ALTER TABLE audit_events DROP COLUMN IF EXISTS model_name;
ALTER TABLE audit_events DROP COLUMN IF EXISTS cost_cents;
ALTER TABLE audit_events DROP COLUMN IF EXISTS tokens_output;
ALTER TABLE audit_events DROP COLUMN IF EXISTS tokens_input;
