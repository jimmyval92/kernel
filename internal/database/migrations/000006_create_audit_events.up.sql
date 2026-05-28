CREATE TABLE IF NOT EXISTS audit_events (
    id VARCHAR(50) PRIMARY KEY,
    customer_id VARCHAR(50),
    chain_id VARCHAR(50),
    agent_id VARCHAR(50) NOT NULL,
    event VARCHAR(50) NOT NULL,
    verdict VARCHAR(50),
    action VARCHAR(100),
    amount NUMERIC,
    currency VARCHAR(10),
    reasoning_trace TEXT,
    result_json JSONB,
    tags JSONB,
    decision_source VARCHAR(20),
    approver VARCHAR(100),
    enforcement_refs JSONB,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_events(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_agent_id ON audit_events(agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_customer_id ON audit_events(customer_id);
