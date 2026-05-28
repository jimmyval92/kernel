-- Revert tier names back to legacy Seed/Scale naming.

UPDATE customers SET plan_tier = 'Seed'  WHERE plan_tier = 'Sandbox';
UPDATE customers SET plan_tier = 'Scale' WHERE plan_tier = 'Pro';

ALTER TABLE customers ALTER COLUMN plan_tier SET DEFAULT 'Seed';
