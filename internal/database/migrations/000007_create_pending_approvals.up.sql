CREATE TABLE IF NOT EXISTS pending_approvals (
    id VARCHAR(50) PRIMARY KEY,
    chain_id VARCHAR(50),
    customer_id VARCHAR(50) NOT NULL DEFAULT '',
    agent_id VARCHAR(50) NOT NULL,
    action VARCHAR(100) NOT NULL,
    scope JSONB NOT NULL,
    status VARCHAR(20) NOT NULL,
    token_id VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_approvals_status ON pending_approvals(status);
CREATE INDEX IF NOT EXISTS idx_approvals_customer ON pending_approvals(customer_id);
