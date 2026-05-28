//go:build integration

package audit

// ADR-0002 — round-trip test for the structured Decision Rationale on a
// scanner-blocked audit event. Build-tag gated (needs TEST_DATABASE_URL +
// migration 000029) so default `go test ./...` stays fast. Same
// TEST_DATABASE_URL + truncate convention as the other integration suites.

import (
	"os"
	"testing"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/governance"
)

func rationaleTestStore(t *testing.T) *PgAuditStore {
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
	// nil chain computer → chain columns stay NULL; we're asserting on
	// rationale, not the hash chain.
	return NewPgAuditStore(db)
}

// A Stripe-key scanner block persists its rationale and reads it back with the
// expected GOV-D-02 control ID — the headline of Hugo's feedback.
func TestRationale_ScannerBlockRoundTrip(t *testing.T) {
	store := rationaleTestStore(t)

	r := governance.ScannerBlock("Stripe Key", "params.body", "")
	entry := AuditEntry{
		CustomerID: "cust-rationale",
		AgentID:    "agent-1",
		Event:      EventSecretBlocked,
		Action:     "charge_card",
		Tags:       []string{"suspicious", "secrets"},
		Rationale:  &r,
	}
	if err := store.LogEvent(entry); err != nil {
		t.Fatalf("LogEvent: %v", err)
	}

	got, err := store.List("cust-rationale")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("List returned %d entries, want 1", len(got))
	}
	if got[0].Rationale == nil {
		t.Fatal("Rationale did not round-trip: got nil")
	}
	if got[0].Rationale.ControlID != "GOV-D-02" {
		t.Errorf("Rationale.ControlID = %q, want GOV-D-02", got[0].Rationale.ControlID)
	}
	if got[0].Rationale.Layer != "scanner" {
		t.Errorf("Rationale.Layer = %q, want scanner", got[0].Rationale.Layer)
	}
	if got[0].Rationale.Verdict != "BLOCKED" {
		t.Errorf("Rationale.Verdict = %q, want BLOCKED", got[0].Rationale.Verdict)
	}

	// GetByID must round-trip the same rationale.
	byID, ok := store.GetByID(got[0].ID)
	if !ok {
		t.Fatalf("GetByID(%s) returned not-found", got[0].ID)
	}
	if byID.Rationale == nil || byID.Rationale.ControlID != "GOV-D-02" {
		t.Errorf("GetByID rationale = %+v, want ControlID GOV-D-02", byID.Rationale)
	}
}

// An event with no rationale persists NULL and reads back as a nil pointer —
// the column is nullable and clean events carry no rationale.
func TestRationale_NilPersistsAsNull(t *testing.T) {
	store := rationaleTestStore(t)

	if err := store.LogEvent(AuditEntry{
		CustomerID: "cust-nil",
		AgentID:    "agent-1",
		Event:      EventActionExecuted,
		Action:     "noop",
	}); err != nil {
		t.Fatalf("LogEvent: %v", err)
	}

	got, err := store.List("cust-nil")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("List returned %d entries, want 1", len(got))
	}
	if got[0].Rationale != nil {
		t.Errorf("Rationale = %+v, want nil for an event with no rationale", got[0].Rationale)
	}
}

// TestRationale_AllLayersRoundTrip covers Feature 1: every governance layer's
// builder produces the expected control_id and that rationale survives the
// Postgres write/read round-trip. Mirrors the handler wiring in
// handler_agent_action.go / handler_approval.go (intent drift, policy DENY,
// default_deny, control group, REQUIRE_HUMAN, allow).
func TestRationale_AllLayersRoundTrip(t *testing.T) {
	store := rationaleTestStore(t)

	cases := []struct {
		name          string
		customerID    string
		event         Event
		rationale     governance.Rationale
		wantControlID string
		wantVerdict   string
	}{
		{
			name:          "intent_drift",
			customerID:    "cust-intent",
			event:         EventIntentDrift,
			rationale:     governance.IntentDrift("payments", "delete_user", "user/42", "action not in intent scope"),
			wantControlID: "GOV-I-01",
			wantVerdict:   "BLOCKED",
		},
		{
			name:          "policy_deny",
			customerID:    "cust-policy-deny",
			event:         EventTokenDenied,
			rationale:     governance.PolicyDeny("wire_transfer", "policy_denial"),
			wantControlID: "GOV-P-01",
			wantVerdict:   "DENY",
		},
		{
			name:          "require_human",
			customerID:    "cust-require-human",
			event:         EventEscalated,
			rationale:     governance.PolicyRequireHuman("wire_transfer", ""),
			wantControlID: "GOV-P-01",
			wantVerdict:   "REQUIRE_HUMAN",
		},
		{
			name:          "default_deny",
			customerID:    "cust-default-deny",
			event:         EventTokenDenied,
			rationale:     governance.DefaultDeny("undeclared_action"),
			wantControlID: "GOV-P-02",
			wantVerdict:   "DENY",
		},
		{
			name:          "control_group",
			customerID:    "cust-control",
			event:         EventControlBlocked,
			rationale:     governance.ControlGroupBlock("charge_card", "spend cap exceeded"),
			wantControlID: "GOV-C-01",
			wantVerdict:   "BLOCKED",
		},
		{
			name:          "allowed",
			customerID:    "cust-allowed",
			event:         EventActionExecuted,
			rationale:     governance.Allowed(),
			wantControlID: "", // clean ALLOW carries no control
			wantVerdict:   "ALLOW",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.rationale
			if err := store.LogEvent(AuditEntry{
				CustomerID: tc.customerID,
				AgentID:    "agent-1",
				Event:      tc.event,
				Action:     "test_action",
				Rationale:  &r,
			}); err != nil {
				t.Fatalf("LogEvent: %v", err)
			}

			got, err := store.List(tc.customerID)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(got) != 1 {
				t.Fatalf("List returned %d entries, want 1", len(got))
			}
			rg := got[0].Rationale
			if rg == nil {
				t.Fatal("Rationale did not round-trip: got nil")
			}
			if rg.ControlID != tc.wantControlID {
				t.Errorf("ControlID = %q, want %q", rg.ControlID, tc.wantControlID)
			}
			if rg.Verdict != tc.wantVerdict {
				t.Errorf("Verdict = %q, want %q", rg.Verdict, tc.wantVerdict)
			}
		})
	}
}
