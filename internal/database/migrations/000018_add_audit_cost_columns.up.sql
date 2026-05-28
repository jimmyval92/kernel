-- Token + cost tracking on audit_events.
--
-- CPO follow-up §1.2: ship the columns now so historical data accumulates
-- before the §3.2 cost analytics dashboard is built. No code reads or writes
-- these yet; SDK callers will populate them optionally on agent-action calls
-- once the SDK update lands in §3.2.
--
-- All nullable per the briefing's bidirectional sql.NullString lesson —
-- read paths must use sql.NullInt64 / sql.NullString for these fields.

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS tokens_input  INTEGER;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS tokens_output INTEGER;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS cost_cents    INTEGER;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS model_name    VARCHAR(64);
