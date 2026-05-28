-- Rename legacy plan tier values to match new Sandbox/Pro/Enterprise naming.
-- Backfill existing rows, then update the column default.

UPDATE customers SET plan_tier = 'Sandbox' WHERE plan_tier = 'Seed';
UPDATE customers SET plan_tier = 'Pro'     WHERE plan_tier = 'Scale';

ALTER TABLE customers ALTER COLUMN plan_tier SET DEFAULT 'Sandbox';
