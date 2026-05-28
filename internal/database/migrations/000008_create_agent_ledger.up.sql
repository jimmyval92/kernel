CREATE TABLE IF NOT EXISTS agent_ledger (
    id SERIAL PRIMARY KEY,
    agent_id VARCHAR(50) NOT NULL,
    action VARCHAR(100) NOT NULL,
    amount NUMERIC NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ledger_agent_time ON agent_ledger(agent_id, created_at);
