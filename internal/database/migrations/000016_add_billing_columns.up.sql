-- Stripe / billing columns on customers.
--
-- All nullable, no UI yet. Pricing spec §2.5: ship the schema now so the
-- billing migration when Stripe wiring lands is 2 days, not 2 months. plan_tier
-- already exists with DEFAULT 'Sandbox' from migration 000014 — not touched
-- here.

ALTER TABLE customers ADD COLUMN IF NOT EXISTS stripe_customer_id     VARCHAR(64);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS stripe_subscription_id VARCHAR(64);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS billing_email          VARCHAR(255);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS price_tier             VARCHAR(32);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS payment_method         VARCHAR(32);
