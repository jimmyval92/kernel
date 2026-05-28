CREATE TABLE IF NOT EXISTS agents (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    key_hash VARCHAR(255) NOT NULL,
    policy_json JSONB,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
