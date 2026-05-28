//go:build integration

// Defense-in-depth test for SavePolicy tenant isolation: a policy id that
// already exists under one customer must NOT be overwritten (or have its owner
// reassigned) by a SavePolicy carrying a different customer_id. Same-customer
// upserts must still work.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/policy/...
package policy_test

import (
	"os"
	"testing"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/policy"
)

func tenantStore(t *testing.T) *policy.PgPolicyStore {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	db, err := database.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	if _, err := db.Exec(`TRUNCATE policies RESTART IDENTITY`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return policy.NewPgPolicyStore(db)
}

func TestSavePolicy_RejectsCrossTenantOverwrite(t *testing.T) {
	store := tenantStore(t)

	const id = "shared-policy-id"

	// Customer A owns the policy.
	owned := &policy.AgentPolicy{
		ID: id, Name: "A's Policy", CustomerID: "cust-a", AgentID: "a-bot",
		GuardrailID: "guardrail-a",
		Rules:       []policy.ABACRule{{Action: "*", Condition: "true", Verdict: "ALLOW"}},
	}
	if err := store.SavePolicy(owned); err != nil {
		t.Fatalf("initial SavePolicy (cust-a): %v", err)
	}

	// Customer B tries to overwrite the SAME id — must be refused.
	attacker := &policy.AgentPolicy{
		ID: id, Name: "B's Hijack", CustomerID: "cust-b", AgentID: "a-bot",
		GuardrailID: "", // would auto-default + wipe A's Layer-1 guardrail if it landed
		Rules:       []policy.ABACRule{{Action: "*", Condition: "true", Verdict: "ALLOW"}},
	}
	if err := store.SavePolicy(attacker); err == nil {
		t.Fatal("SavePolicy accepted a cross-tenant overwrite; expected an error")
	}

	// A's policy must be completely unchanged — no overwrite, no owner reassign.
	got, err := store.GetPolicy(id)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if got.CustomerID != "cust-a" {
		t.Errorf("owner reassigned: customer_id = %q, want cust-a", got.CustomerID)
	}
	if got.Name != "A's Policy" {
		t.Errorf("name overwritten: %q, want A's Policy", got.Name)
	}
	if got.GuardrailID != "guardrail-a" {
		t.Errorf("guardrail overwritten: %q, want guardrail-a", got.GuardrailID)
	}

	// Same-customer upsert must still work (regression).
	owned.Name = "A's Updated Policy"
	owned.GuardrailID = "guardrail-a-v2"
	owned.ControlID = "control-a"
	if err := store.SavePolicy(owned); err != nil {
		t.Fatalf("same-customer SavePolicy: %v", err)
	}
	got2, err := store.GetPolicy(id)
	if err != nil {
		t.Fatalf("GetPolicy after same-customer update: %v", err)
	}
	if got2.Name != "A's Updated Policy" || got2.GuardrailID != "guardrail-a-v2" || got2.ControlID != "control-a" {
		t.Errorf("same-customer update didn't apply: %+v", got2)
	}

	// And a brand-new id for B inserts fine (fresh insert unaffected).
	fresh := &policy.AgentPolicy{
		ID: "b-policy-id", Name: "B's Own", CustomerID: "cust-b", AgentID: "b-bot",
		GuardrailID: "guardrail-b",
		Rules:       []policy.ABACRule{{Action: "*", Condition: "true", Verdict: "ALLOW"}},
	}
	if err := store.SavePolicy(fresh); err != nil {
		t.Fatalf("fresh insert for cust-b: %v", err)
	}
}
