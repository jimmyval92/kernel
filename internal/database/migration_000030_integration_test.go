//go:build integration

// Up/down test for migration 000030 (pending_approvals.workspace_id). In
// package `database` so it can reach the embedded migrationsFS. Exercises the
// last migration in isolation: full up → step down 1 → step up 1, asserting
// the column appears, disappears, and reappears.
//
//	Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//	          go test -tags=integration ./internal/database/...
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

	// Ensure we start from latest so Migrate(N) has a clean version to move
	// from regardless of the DB's prior state.
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("up: %v", err)
	}

	// Target version 30 EXPLICITLY rather than Steps(-1): this test must
	// exercise 000030 specifically, not "whatever the latest migration is" —
	// otherwise adding 000031+ silently re-points it at the wrong migration.
	if err := m.Migrate(30); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("migrate to 30: %v", err)
	}
	if !columnExists(t, db, "pending_approvals", "workspace_id") {
		t.Fatal("at v30: pending_approvals.workspace_id missing (up failed)")
	}

	// Down to 29 — 000030's down must drop the column.
	if err := m.Migrate(29); err != nil {
		t.Fatalf("migrate to 29: %v", err)
	}
	if columnExists(t, db, "pending_approvals", "workspace_id") {
		t.Fatal("at v29: pending_approvals.workspace_id still present (down failed)")
	}

	// Back up to 30 — re-applies cleanly.
	if err := m.Migrate(30); err != nil {
		t.Fatalf("migrate back to 30: %v", err)
	}
	if !columnExists(t, db, "pending_approvals", "workspace_id") {
		t.Fatal("at v30 again: pending_approvals.workspace_id missing (re-up failed)")
	}

	// Restore latest so sibling tests see the full schema.
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("restore latest: %v", err)
	}
}
