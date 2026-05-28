ALTER TABLE customers DROP COLUMN IF EXISTS payment_method;
ALTER TABLE customers DROP COLUMN IF EXISTS price_tier;
ALTER TABLE customers DROP COLUMN IF EXISTS billing_email;
ALTER TABLE customers DROP COLUMN IF EXISTS stripe_subscription_id;
ALTER TABLE customers DROP COLUMN IF EXISTS stripe_customer_id;
