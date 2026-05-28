//go:build integration

// Up/down test for migration 000030 (pending_approvals.workspace_id). In
// package `database` so it can reach the embedded migrationsFS. Exercises the
// last migration in isolation: full up → step down 1 → step up 1, asserting
// the column appears, disappears, and reappears.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/database/...
package database

import (
	"database/sql"
	"os"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	_ "github.com/lib/pq"
)

func newMigrator(t *testing.T, db *sql.DB) *migrate.Migrate {
	t.Helper()
	src, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		t.Fatalf("iofs source: %v", err)
	}
	drv, err := postgres.WithInstance(db, &postgres.Config{})
	if err != nil {
		t.Fatalf("postgres driver: %v", err)
	}
	m, err := migrate.NewWithInstance("iofs", src, "postgres", drv)
	if err != nil {
		t.Fatalf("migrate init: %v", err)
	}
	return m
}

func columnExists(t *testing.T, db *sql.DB, table, col string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM information_schema.columns WHERE table_name = $1 AND column_name = $2`,
		table, col,
	).Scan(&n); err != nil {
		t.Fatalf("column lookup: %v", err)
	}
	return n > 0
}

func TestMigration000030_PendingApprovalsWorkspaceID(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	db, err := Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer db.Close()

	m := newMigrator(t, db)

	// Up to latest — column present.
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("up: %v", err)
	}
	if !columnExists(t, db, "pending_approvals", "workspace_id") {
		t.Fatal("after up: pending_approvals.workspace_id missing")
	}

	// Step down one migration (rolls back 000030) — column gone.
	if err := m.Steps(-1); err != nil {
		t.Fatalf("down 1: %v", err)
	}
	if columnExists(t, db, "pending_approvals", "workspace_id") {
		t.Fatal("after down: pending_approvals.workspace_id still present")
	}

	// Re-apply — column back. Leaves the schema at latest for sibling tests.
	if err := m.Steps(1); err != nil {
		t.Fatalf("re-up: %v", err)
	}
	if !columnExists(t, db, "pending_approvals", "workspace_id") {
		t.Fatal("after re-up: pending_approvals.workspace_id missing")
	}
}
