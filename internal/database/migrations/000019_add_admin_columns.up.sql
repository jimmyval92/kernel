-- Admin lifecycle columns on customers.
--
-- Per `tasks/todo.md` Phase 4 Internal Admin Dashboard. Jimmy and Hugo need
-- to activate / block customers + an explicit ceiling override per pricing
-- spec §1.4 mitigation (so a Pro customer about to hit the 150k wall can be
-- bumped without a code deploy).
--
-- `active` defaults true so the brand-new customer signup flow doesn't need
-- to flip a bit. `blocked` defaults false. Both are surfaced in the admin UI.

ALTER TABLE customers ADD COLUMN IF NOT EXISTS active                  BOOLEAN     NOT NULL DEFAULT TRUE;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS blocked                 BOOLEAN     NOT NULL DEFAULT FALSE;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS notes                   TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS activated_at            TIMESTAMPTZ;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS activated_by            VARCHAR(255);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS action_ceiling_override INTEGER;
