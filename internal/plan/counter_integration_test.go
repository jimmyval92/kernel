//go:build integration

package plan_test

// Counter integration tests — exercise the atomic UPDATE in
// CheckActionAllowed against real Postgres. Build-tag gated so default unit
// runs stay fast. Same TEST_DATABASE_URL convention as
// internal/playground/integration_test.go.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/plan"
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
	// Wipe the slate so test ordering doesn't matter.
	if _, err := db.Exec(`TRUNCATE audit_events, pending_approvals, agent_ledger, policies, guardrails, control_groups, customer_targets, agents, users, playground_signups, workspaces, customers RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return db
}

// seedWorkspace inserts a customer + a workspace at a chosen counter state.
// usedAlready is the pre-increment counter value; periodStart is when the
// stored period began (use time.Now() for "current month", or last month for
// rollover tests).
func seedWorkspace(t *testing.T, db *sql.DB, customerID, kind string, usedAlready int, periodStart time.Time) string {
	t.Helper()
	if _, err := db.Exec(
		`INSERT INTO customers (id, name, plan_tier) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
		customerID, "Counter Test "+customerID, "Pro",
	); err != nil {
		t.Fatalf("insert customer: %v", err)
	}
	workspaceID := customerID + "-" + kind
	if _, err := db.Exec(
		`INSERT INTO workspaces (id, customer_id, kind, actions_used_this_period, actions_period_started_at)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (id) DO UPDATE SET actions_used_this_period = EXCLUDED.actions_used_this_period, actions_period_started_at = EXCLUDED.actions_period_started_at`,
		workspaceID, customerID, kind, usedAlready, periodStart,
	); err != nil {
		t.Fatalf("insert workspace: %v", err)
	}
	return workspaceID
}

func TestCheckActionAllowed_ProSoftWarningCrossing(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	// Pro soft warning fires at 100,000. Seed at 99,999 — next increment crosses.
	wsID := seedWorkspace(t, db, "soft-warn", "prod", 99_999, time.Now())

	res, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierPro)
	if err != nil {
		t.Fatalf("CheckActionAllowed: %v", err)
	}
	if res.NewValue != 100_000 {
		t.Errorf("NewValue = %d, want 100000", res.NewValue)
	}
	if !res.CrossedSoftWarning {
		t.Error("CrossedSoftWarning = false, want true (just hit threshold)")
	}

	// Second increment: counter goes to 100,001. Already past the threshold —
	// must NOT fire CrossedSoftWarning again (would be noisy spam).
	res, err = m.CheckActionAllowed(context.Background(), wsID, plan.TierPro)
	if err != nil {
		t.Fatalf("CheckActionAllowed 2nd: %v", err)
	}
	if res.CrossedSoftWarning {
		t.Error("CrossedSoftWarning fired twice — must fire exactly once at the crossing")
	}
}

func TestCheckActionAllowed_ProHardCeilingHit(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	// Pro ceiling = 150,000. Seed at 149,999: one more should succeed; the one
	// after that must deny with CeilingHit=true.
	wsID := seedWorkspace(t, db, "ceiling-hit", "prod", 149_999, time.Now())

	if _, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierPro); err != nil {
		t.Fatalf("expected 150000th to succeed, got %v", err)
	}

	_, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierPro)
	var pe *plan.PlanLimitError
	if !errors.As(err, &pe) {
		t.Fatalf("expected PlanLimitError, got %v", err)
	}
	if !pe.CeilingHit {
		t.Errorf("expected CeilingHit=true (at hard ceiling), got false (would shape as wrong upsell)")
	}
	if pe.Cap != 150_000 {
		t.Errorf("Cap = %d, want 150000", pe.Cap)
	}
}

func TestCheckActionAllowed_SandboxCapHit(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	// Sandbox cap = 5,000. At 4,999 → next allowed (counter 5000). After that → denied.
	wsID := seedWorkspace(t, db, "sandbox-cap", "sandbox", 4_999, time.Now())

	if _, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierSandbox); err != nil {
		t.Fatalf("expected 5000th to succeed, got %v", err)
	}

	_, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierSandbox)
	var pe *plan.PlanLimitError
	if !errors.As(err, &pe) {
		t.Fatalf("expected PlanLimitError at sandbox cap, got %v", err)
	}
	// Sandbox: cap == ceiling == 5000 (hard stop, no overage). CeilingHit also fires.
	if !pe.CeilingHit {
		t.Errorf("Sandbox has cap==ceiling==5000; expected CeilingHit=true")
	}
}

func TestCheckActionAllowed_EnterpriseUnlimited(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	wsID := seedWorkspace(t, db, "ent-unlim", "prod", 999_999, time.Now())

	res, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierEnterprise)
	if err != nil {
		t.Fatalf("Enterprise must never deny on action quota, got %v", err)
	}
	if res.NewValue != 1_000_000 {
		t.Errorf("NewValue = %d, want 1000000", res.NewValue)
	}
}

func TestCheckActionAllowed_PeriodRollover(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	// Stored period is 2 months ago + counter at the sandbox cap. Next request
	// must reset the period and succeed (counter = 1).
	twoMonthsAgo := time.Date(time.Now().Year(), time.Now().Month()-2, 1, 0, 0, 0, 0, time.UTC)
	wsID := seedWorkspace(t, db, "rollover", "sandbox", 5_000, twoMonthsAgo)

	res, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierSandbox)
	if err != nil {
		t.Fatalf("expected period rollover to reset counter, got %v", err)
	}
	if res.NewValue != 1 {
		t.Errorf("after rollover NewValue = %d, want 1 (counter reset, this is the new first request)", res.NewValue)
	}

	// Confirm the period stamp moved forward in the DB.
	var periodStart time.Time
	if err := db.QueryRow(`SELECT actions_period_started_at FROM workspaces WHERE id = $1`, wsID).Scan(&periodStart); err != nil {
		t.Fatalf("read period: %v", err)
	}
	if periodStart.Year() < time.Now().UTC().Year() || (periodStart.Year() == time.Now().UTC().Year() && periodStart.Month() < time.Now().UTC().Month()) {
		t.Errorf("period_started_at = %v, expected current month UTC", periodStart)
	}
}

func TestCheckActionAllowed_DeniedDoesNotIncrement(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	wsID := seedWorkspace(t, db, "no-increment", "sandbox", 5_000, time.Now())

	_, err := m.CheckActionAllowed(context.Background(), wsID, plan.TierSandbox)
	if err == nil {
		t.Fatal("expected denial, got success")
	}

	// Counter must stay at 5000, not bump to 5001.
	var v int
	if err := db.QueryRow(`SELECT actions_used_this_period FROM workspaces WHERE id = $1`, wsID).Scan(&v); err != nil {
		t.Fatalf("read counter: %v", err)
	}
	if v != 5_000 {
		t.Errorf("counter = %d after denial, want 5000 (deny path must not increment)", v)
	}
}

func TestCheckAIDraftAllowed_SandboxAlwaysDenied(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	wsID := seedWorkspace(t, db, "ai-sandbox", "sandbox", 0, time.Now())

	// Sandbox cap = 0 → immediately denied. The DB never even gets touched.
	_, err := m.CheckAIDraftAllowed(context.Background(), wsID, plan.TierSandbox)
	var pe *plan.PlanLimitError
	if !errors.As(err, &pe) {
		t.Fatalf("Sandbox AI drafts must deny with PlanLimitError, got %v", err)
	}
	if pe.Cap != 0 {
		t.Errorf("Cap = %d, want 0 (Sandbox AI drafts = feature off)", pe.Cap)
	}
}

func TestCheckAIDraftAllowed_ProAt25Denies(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	wsID := seedWorkspace(t, db, "ai-pro", "prod", 0, time.Now())
	// Seed the ai_drafts counter at 24 — 25th allowed, 26th denied.
	if _, err := db.Exec(`UPDATE workspaces SET ai_drafts_used_this_period = 24, ai_drafts_period_started_at = NOW() WHERE id = $1`, wsID); err != nil {
		t.Fatalf("seed ai_drafts: %v", err)
	}

	if _, err := m.CheckAIDraftAllowed(context.Background(), wsID, plan.TierPro); err != nil {
		t.Fatalf("25th ai_draft must succeed, got %v", err)
	}
	_, err := m.CheckAIDraftAllowed(context.Background(), wsID, plan.TierPro)
	var pe *plan.PlanLimitError
	if !errors.As(err, &pe) {
		t.Fatalf("26th ai_draft must deny with PlanLimitError, got %v", err)
	}
	if pe.Cap != 25 {
		t.Errorf("Cap = %d, want 25", pe.Cap)
	}
}

func TestQuotaUsage_ReadOnly(t *testing.T) {
	db := testDB(t)
	defer db.Close()
	m := plan.NewManager(db)

	wsID := seedWorkspace(t, db, "quota-read", "prod", 12_345, time.Now())

	used, cap, resetAt, err := m.QuotaUsage(context.Background(), wsID, "actions", plan.TierPro)
	if err != nil {
		t.Fatalf("QuotaUsage: %v", err)
	}
	if used != 12_345 {
		t.Errorf("used = %d, want 12345 (must not increment)", used)
	}
	if cap != 50_000 {
		t.Errorf("cap = %d, want 50000 (Pro tier)", cap)
	}
	if resetAt.Before(time.Now()) {
		t.Errorf("resetAt = %v, expected future (next month UTC)", resetAt)
	}

	// Re-read: must still be 12345 (no increment).
	used2, _, _, _ := m.QuotaUsage(context.Background(), wsID, "actions", plan.TierPro)
	if used2 != used {
		t.Errorf("QuotaUsage incremented (%d → %d) — must be read-only", used, used2)
	}
}
