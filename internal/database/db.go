package database

import (
	"database/sql"
	"fmt"

	_ "github.com/lib/pq"
)

// Connect opens a shared PostgreSQL connection pool.
// All stores share this single pool instead of opening their own connections.
func Connect(dbURL string) (*sql.DB, error) {
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		return nil, fmt.Errorf("database.Connect: %w", err)
	}

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("database.Connect: ping failed: %w", err)
	}

	// Sensible pool defaults for production
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)

	return db, nil
}
