CREATE TABLE IF NOT EXISTS customers (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    phone VARCHAR(50),
    plan_tier VARCHAR(50) DEFAULT 'Seed',
    webhook_url TEXT,
    webhook_secret TEXT,
    slack_webhook_url TEXT,
    dashboard_theme VARCHAR(50) DEFAULT 'vibrant',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
