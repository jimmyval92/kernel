//go:build integration

package integration_test

// Integration tests for the customer_integrations Postgres store.
// Build-tag gated so default `go test ./...` stays fast. Same
// TEST_DATABASE_URL + truncate convention as
// internal/plan/counter_integration_test.go and
// internal/playground/integration_test.go.

import (
	"database/sql"
	"errors"
	"os"
	"testing"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/integration"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	db, err := database.Connect(url)
	if err != nil {
		t.Fatalf("connect TEST_DATABASE_URL: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	// customer_integrations CASCADEs from customers; include it explicitly
	// alongside the existing tenant-data tables for tidy isolation when
	// other packages truncate next.
	if _, err := db.Exec(`TRUNCATE customer_integrations, audit_events, pending_approvals, agent_ledger, policies, guardrails, control_groups, customer_targets, agents, users, playground_signups, workspaces, customers RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return db
}

func seedCustomer(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO customers (id, name, plan_tier) VALUES ($1, $2, $3)
		 ON CONFLICT (id) DO NOTHING`,
		id, "Integration Test "+id, "Pro",
	); err != nil {
		t.Fatalf("insert customer: %v", err)
	}
	// Mirror customer.Store.CreateCustomer: every customer gets a sandbox +
	// prod workspace. Tests pass `<id>-prod` as workspace_id to UpsertSlack,
	// so the FK target needs to exist.
	for _, kind := range []string{"sandbox", "prod"} {
		if _, err := db.Exec(
			`INSERT INTO workspaces (id, customer_id, kind) VALUES ($1, $2, $3)
			 ON CONFLICT (id) DO NOTHING`,
			id+"-"+kind, id, kind,
		); err != nil {
			t.Fatalf("insert workspace %s: %v", kind, err)
		}
	}
}

func slackCfg() integration.SlackConfig {
	return integration.SlackConfig{
		BotTokenCiphertext: []byte{0x01, 0x02, 0x03},
		BotTokenNonce:      []byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab},
		TeamID:             "T0000ACME",
		TeamName:           "Acme Corp",
		DefaultChannelID:   "C123APPROVALS",
		DefaultChannelName: "#approvals",
		AuthedUserID:       "U999ADMIN",
		Scopes:             []string{"chat:write", "channels:read"},
	}
}

func TestPgStore_UpsertSlack_CreatesRow(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	seedCustomer(t, db, "cus_w19a")
	s := integration.NewPgStore(db)

	got, err := s.UpsertSlack("cus_w19a", "cus_w19a-prod", slackCfg())
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if got.ID == "" {
		t.Fatal("expected ID populated")
	}
	if got.Kind != integration.KindSlack || !got.Enabled {
		t.Fatalf("unexpected row shape: %+v", got)
	}
	if got.CreatedAt.IsZero() {
		t.Fatal("CreatedAt not populated")
	}
}

func TestPgStore_UpsertSlack_ReplacesExisting(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	seedCustomer(t, db, "cus_w19b")
	s := integration.NewPgStore(db)

	first, err := s.UpsertSlack("cus_w19b", "cus_w19b-prod", slackCfg())
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	cfg2 := slackCfg()
	cfg2.DefaultChannelID = "C456REVIEWS"
	cfg2.DefaultChannelName = "#reviews"
	second, err := s.UpsertSlack("cus_w19b", "cus_w19b-prod", cfg2)
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if first.ID != second.ID {
		t.Fatalf("expected same row reused; first=%s second=%s", first.ID, second.ID)
	}
	// Verify the config actually changed
	got, err := integration.SlackConfigFromJSON(second)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.DefaultChannelID != "C456REVIEWS" {
		t.Fatalf("config not updated: %+v", got)
	}
}

func TestPgStore_GetEnabled_HappyPath(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	seedCustomer(t, db, "cus_w19c")
	s := integration.NewPgStore(db)
	if _, err := s.UpsertSlack("cus_w19c", "cus_w19c-prod", slackCfg()); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetEnabled("cus_w19c", integration.KindSlack)
	if err != nil {
		t.Fatalf("get enabled: %v", err)
	}
	cfg, err := integration.SlackConfigFromJSON(got)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.TeamID != "T0000ACME" {
		t.Fatalf("config round-trip lost data: %+v", cfg)
	}
}

func TestPgStore_GetEnabled_HiddenWhenDisabled(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	seedCustomer(t, db, "cus_w19d")
	s := integration.NewPgStore(db)
	row, _ := s.UpsertSlack("cus_w19d", "", slackCfg())
	if err := s.SetEnabled(row.ID, "cus_w19d", false); err != nil {
		t.Fatal(err)
	}
	_, err := s.GetEnabled("cus_w19d", integration.KindSlack)
	if !errors.Is(err, integration.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on disabled row, got: %v", err)
	}
	// Re-enable restores visibility — no re-OAuth needed (Cleanup-1).
	if err := s.SetEnabled(row.ID, "cus_w19d", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetEnabled("cus_w19d", integration.KindSlack); err != nil {
		t.Fatalf("re-enable should restore visibility: %v", err)
	}
}

func TestPgStore_GetEnabled_OtherCustomerInvisible(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	seedCustomer(t, db, "cus_w19e1")
	seedCustomer(t, db, "cus_w19e2")
	s := integration.NewPgStore(db)
	if _, err := s.UpsertSlack("cus_w19e1", "", slackCfg()); err != nil {
		t.Fatal(err)
	}
	_, err := s.GetEnabled("cus_w19e2", integration.KindSlack)
	if !errors.Is(err, integration.ErrNotFound) {
		t.Fatalf("customer scoping leaked: %v", err)
	}
}

func TestPgStore_Delete_ScopedToCustomer(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	seedCustomer(t, db, "cus_w19f1")
	seedCustomer(t, db, "cus_w19f2")
	s := integration.NewPgStore(db)
	r1, _ := s.UpsertSlack("cus_w19f1", "", slackCfg())

	// Wrong customer can't delete cus_w19f1's row.
	err := s.Delete(r1.ID, "cus_w19f2")
	if !errors.Is(err, integration.ErrNotFound) {
		t.Fatalf("cross-customer delete should ErrNotFound, got: %v", err)
	}
	// Right customer succeeds.
	if err := s.Delete(r1.ID, "cus_w19f1"); err != nil {
		t.Fatalf("scoped delete: %v", err)
	}
	if _, err := s.GetByID(r1.ID, "cus_w19f1"); !errors.Is(err, integration.ErrNotFound) {
		t.Fatalf("row should be gone, got: %v", err)
	}
}

func TestPgStore_CountByKind_FailClosedBootSignal(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	s := integration.NewPgStore(db)

	n, err := s.CountByKind(integration.KindSlack)
	if err != nil {
		t.Fatalf("count empty: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected 0 Slack rows post-truncate, got %d", n)
	}

	seedCustomer(t, db, "cus_w19g")
	if _, err := s.UpsertSlack("cus_w19g", "", slackCfg()); err != nil {
		t.Fatal(err)
	}
	n, _ = s.CountByKind(integration.KindSlack)
	if n != 1 {
		t.Fatalf("expected 1 Slack row, got %d", n)
	}
}

func TestPgStore_ListByCustomer(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	seedCustomer(t, db, "cus_w19h")
	s := integration.NewPgStore(db)

	if _, err := s.UpsertSlack("cus_w19h", "", slackCfg()); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListByCustomer("cus_w19h")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 1 || got[0].Kind != integration.KindSlack {
		t.Fatalf("unexpected list: %+v", got)
	}
}

func TestPgStore_InvalidKind_RejectedAtBoundary(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	s := integration.NewPgStore(db)
	_, err := s.GetEnabled("cus_w19_any", integration.Kind("not_a_real_kind"))
	if !errors.Is(err, integration.ErrInvalidKind) {
		t.Fatalf("expected ErrInvalidKind, got: %v", err)
	}
}
