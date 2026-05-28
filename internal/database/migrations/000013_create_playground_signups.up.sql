CREATE TABLE IF NOT EXISTS playground_signups (
    id VARCHAR(50) PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    ip_address VARCHAR(50),
    user_agent TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_playground_signups_email ON playground_signups(email);
CREATE INDEX idx_playground_signups_created ON playground_signups(created_at);
