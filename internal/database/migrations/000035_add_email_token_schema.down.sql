DROP INDEX IF EXISTS idx_password_reset_user;
DROP INDEX IF EXISTS idx_password_reset_email_created;
DROP TABLE IF EXISTS password_reset_tokens;
ALTER TABLE users DROP COLUMN IF EXISTS verify_token_consumed_at;
ALTER TABLE users DROP COLUMN IF EXISTS verify_token_expires_at;
ALTER TABLE users DROP COLUMN IF EXISTS verify_token_hash;
