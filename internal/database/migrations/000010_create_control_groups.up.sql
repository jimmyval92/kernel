CREATE TABLE IF NOT EXISTS control_groups (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    customer_id VARCHAR(50),
    settings JSONB
);
