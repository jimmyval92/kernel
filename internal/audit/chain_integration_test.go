//go:build integration

// W2.1 Day-2 — DB-backed tests for the per-customer hash chain + VerifyChain.
// Gated by //go:build integration; needs TEST_DATABASE_URL. Same connect +
// migrate + truncate convention as the other integration suites.

package audit

import (
	"database/sql"
	"os"
	"testing"

	"github.com/onkernel/kernel/internal/database"
)

func chainTestSetup(t *testing.T) (*sql.DB, *PgAuditStore, *ChainComputer) {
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
	if _, err := db.Exec(`TRUNCATE audit_events RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	signer := LoadOrGenerateAuditSigner() // ephemeral key — fine for a test run
	cc := NewChainComputer(db, signer)
	store := NewPgAuditStore(db)
	store.SetChainComputer(cc)
	return db, store, cc
}

func logChain(t *testing.T, store *PgAuditStore, cust string, actions ...string) {
	t.Helper()
	for i, action := range actions {
		if err := store.LogEvent(AuditEntry{
			CustomerID: cust, AgentID: "bot", Event: EventActionExecuted,
			Action: action, Result: "ok",
		}); err != nil {
			t.Fatalf("log event %d (%s): %v", i, action, err)
		}
	}
}

// Intact chain verifies clean (-1); mutating a row's result_json post-write is
// detected at that exact chain_seq. This is the headline tamper-evidence proof.
func TestVerifyChain_IntactThenTamper(t *testing.T) {
	db, store, cc := chainTestSetup(t)
	cust := "verify-intact-co"
	logChain(t, store, cust, "wire_transfer", "send_email", "process_document")

	if bad, err := cc.VerifyChain(db, cust); err != nil || bad != -1 {
		t.Fatalf("intact chain: got (bad=%d, err=%v), want (-1, nil)", bad, err)
	}

	// Mutate chain_seq=2's result_json after the fact. The stored chain_hash
	// is unchanged, but VerifyChain re-derives the hash from the new value →
	// mismatch at seq 2.
	if _, err := db.Exec(
		`UPDATE audit_events SET result_json = $1 WHERE customer_id=$2 AND chain_seq=2`,
		[]byte(`"tampered"`), cust,
	); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if bad, err := cc.VerifyChain(db, cust); err != nil || bad != 2 {
		t.Fatalf("tampered chain: got (bad=%d, err=%v), want (2, nil)", bad, err)
	}
}

// Deleting a middle row breaks sequence monotonicity → detected at the gap.
func TestVerifyChain_SequenceGap(t *testing.T) {
	db, store, cc := chainTestSetup(t)
	cust := "verify-gap-co"
	logChain(t, store, cust, "a", "b", "c")

	if _, err := db.Exec(`DELETE FROM audit_events WHERE customer_id=$1 AND chain_seq=2`, cust); err != nil {
		t.Fatalf("delete: %v", err)
	}
	// Rows now have seq 1, 3 — the verifier expects 2 after 1.
	if bad, err := cc.VerifyChain(db, cust); err != nil || bad != 3 {
		t.Fatalf("gap chain: got (bad=%d, err=%v), want (3, nil)", bad, err)
	}
}

// An empty chain (no rows for the customer) is vacuously intact.
func TestVerifyChain_EmptyChainIntact(t *testing.T) {
	db, _, cc := chainTestSetup(t)
	if bad, err := cc.VerifyChain(db, "nobody-co"); err != nil || bad != -1 {
		t.Fatalf("empty chain: got (bad=%d, err=%v), want (-1, nil)", bad, err)
	}
}
