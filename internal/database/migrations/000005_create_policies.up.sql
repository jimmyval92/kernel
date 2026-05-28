CREATE TABLE IF NOT EXISTS policies (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    customer_id VARCHAR(50) NOT NULL,
    agent_id VARCHAR(50),
    guardrail_id VARCHAR(50),
    control_id VARCHAR(50),
    rules_json JSONB
);

CREATE TABLE IF NOT EXISTS agent_policies (
    agent_id VARCHAR(50) NOT NULL,
    policy_id VARCHAR(50) NOT NULL,
    PRIMARY KEY (agent_id, policy_id)
);
