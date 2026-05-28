//go:build integration

// Up/down test for migration 000031 (audit_events.context). Targets version 31
// explicitly (not Steps) so future migrations don't re-point it. Reuses
// newMigrator / columnExists from migration_000030_integration_test.go.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/database/...
package database

import (
	"os"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/lib/pq"
)

func TestMigration000031_AuditContext(t *testing.T) {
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

	// v31 → context present.
	if err := m.Migrate(31); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("migrate to 31: %v", err)
	}
	if !columnExists(t, db, "audit_events", "context") {
		t.Fatal("at v31: audit_events.context missing (up failed)")
	}

	// Down to 30 → context dropped.
	if err := m.Migrate(30); err != nil {
		t.Fatalf("migrate to 30: %v", err)
	}
	if columnExists(t, db, "audit_events", "context") {
		t.Fatal("at v30: audit_events.context still present (down failed)")
	}

	// Back up to 31 → re-applies; restore latest for sibling tests.
	if err := m.Migrate(31); err != nil {
		t.Fatalf("migrate back to 31: %v", err)
	}
	if !columnExists(t, db, "audit_events", "context") {
		t.Fatal("at v31 again: audit_events.context missing (re-up failed)")
	}
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("restore latest: %v", err)
	}
}
