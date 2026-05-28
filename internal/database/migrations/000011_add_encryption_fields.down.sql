ALTER TABLE customers DROP COLUMN IF EXISTS public_key_pem;
ALTER TABLE customers DROP COLUMN IF EXISTS public_key_id;

ALTER TABLE policies DROP COLUMN IF EXISTS encryption_enabled;
