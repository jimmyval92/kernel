package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

// The parent_audit_id field (Sprint 04, GOV-V-01) is included in the chain's
// canonical form with omitempty semantics. These tests pin the three properties
// that make the chain-compute change safe + useful:
//   1. absent for ordinary (parent-less) rows → existing chains verify unchanged
//   2. present for reconciliation rows
//   3. tamper-evident — relinking the parent changes the canonical form (hence
//      the chain hash), so a signed reconciliation row can't be silently
//      repointed onto a different decision.

func TestCanonicalEntryJSON_ParentAuditID_OmittedWhenEmpty(t *testing.T) {
	e := AuditEntry{
		ID: "evt-1", CustomerID: "cust-A", WorkspaceID: "ws", ChainID: "chain",
		Event: "action_executed", AgentID: "bot", Action: "issue_refund",
		Amount: 100, Currency: "GBP", Timestamp: "2026-06-11T00:00:00Z",
	}
	b, err := CanonicalEntryJSON(e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "parent_audit_id") {
		t.Fatalf("parent_audit_id leaked into the canonical form of a parent-less row: %s", b)
	}
}

func TestCanonicalEntryJSON_ParentAuditID_PresentWhenSet(t *testing.T) {
	e := AuditEntry{
		ID: "evt-2", CustomerID: "cust-A", Event: "execution_reconciled",
		ParentAuditID: "evt-1", Timestamp: "2026-06-11T00:00:00Z",
	}
	b, err := CanonicalEntryJSON(e)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["parent_audit_id"] != "evt-1" {
		t.Fatalf("parent_audit_id missing/wrong in canonical form: %s", b)
	}
}

func TestCanonicalEntryJSON_ParentAuditID_TamperEvident(t *testing.T) {
	base := AuditEntry{
		ID: "evt-2", CustomerID: "cust-A", Event: "execution_reconciled",
		ParentAuditID: "evt-1", Timestamp: "2026-06-11T00:00:00Z",
	}
	relinked := base
	relinked.ParentAuditID = "evt-99" // attacker repoints onto a different decision

	a, _ := CanonicalEntryJSON(base)
	b, _ := CanonicalEntryJSON(relinked)
	if string(a) == string(b) {
		t.Fatal("relinking parent_audit_id left the canonical form unchanged — not tamper-evident")
	}
}
