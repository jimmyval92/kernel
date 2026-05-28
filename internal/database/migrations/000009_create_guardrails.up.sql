CREATE TABLE IF NOT EXISTS guardrails (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    customer_id VARCHAR(50),
    settings JSONB
);
