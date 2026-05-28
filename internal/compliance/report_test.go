package compliance

import (
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/governance"
)

// TestRenderTaskReport_GeneralFormat covers the three row shapes the general
// format must handle: a structured block (full rationale), a manual decision
// (approver provenance), and a legacy row (NULL rationale → fallback note).
func TestRenderTaskReport_GeneralFormat(t *testing.T) {
	scanRat := governance.ScannerBlock("Stripe Key", "params.body", "")
	allowRat := governance.Allowed()

	entries := []audit.AuditEntry{
		{
			Timestamp: "2026-05-28T10:00:00Z",
			Event:     audit.EventSecretBlocked,
			AgentID:   "bot-1",
			Action:    "charge_card",
			Rationale: &scanRat,
		},
		{
			Timestamp:      "2026-05-28T10:01:00Z",
			Event:          audit.EventApproved,
			AgentID:        "bot-1",
			Action:         "wire_transfer",
			DecisionSource: "manual",
			Approver:       "approver@acme.com",
			Rationale:      &allowRat,
		},
		{
			// Legacy: no structured rationale.
			Timestamp: "2026-05-28T10:02:00Z",
			Event:     audit.EventActionExecuted,
			AgentID:   "bot-1",
			Action:    "noop",
			Result:    "executed (legacy row, no rationale)",
		},
	}

	gen := time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC)
	rep := RenderTaskReport("acme", "chain-xyz", entries, gen)

	if rep.Scope != "task" || rep.ID != "chain-xyz" || rep.Format != FormatGeneral {
		t.Fatalf("report header wrong: %+v", rep)
	}
	if rep.CustomerID != "acme" {
		t.Errorf("CustomerID = %q, want acme", rep.CustomerID)
	}
	if rep.GeneratedAt != "2026-05-28T12:00:00Z" {
		t.Errorf("GeneratedAt = %q, want 2026-05-28T12:00:00Z", rep.GeneratedAt)
	}
	if rep.EventCount != 3 || len(rep.Events) != 3 {
		t.Fatalf("EventCount = %d / len = %d, want 3", rep.EventCount, len(rep.Events))
	}

	// Order must be preserved (store returns chronological).
	if rep.Events[0].Timestamp != "2026-05-28T10:00:00Z" || rep.Events[2].Timestamp != "2026-05-28T10:02:00Z" {
		t.Errorf("event order not preserved: %+v", rep.Events)
	}

	// [0] structured scanner block → full rationale flattened.
	e0 := rep.Events[0]
	if e0.ControlID != "GOV-D-02" {
		t.Errorf("e0.ControlID = %q, want GOV-D-02", e0.ControlID)
	}
	if e0.Layer != "scanner" || e0.Verdict != "BLOCKED" {
		t.Errorf("e0 layer/verdict = %q/%q, want scanner/BLOCKED", e0.Layer, e0.Verdict)
	}
	if e0.OWASP != "LLM06" {
		t.Errorf("e0.OWASP = %q, want LLM06", e0.OWASP)
	}
	if e0.EUAIAct == "" || e0.MatchedField != "params.body" || e0.Remediation == "" {
		t.Errorf("e0 missing rationale detail: %+v", e0)
	}
	if e0.Legacy {
		t.Errorf("e0 should not be legacy")
	}

	// [1] manual decision → approver + provenance preserved.
	e1 := rep.Events[1]
	if e1.Approver != "approver@acme.com" || e1.DecisionSource != "manual" {
		t.Errorf("e1 provenance wrong: approver=%q source=%q", e1.Approver, e1.DecisionSource)
	}
	if e1.Verdict != "ALLOW" {
		t.Errorf("e1.Verdict = %q, want ALLOW", e1.Verdict)
	}

	// [2] legacy → fallback note + raw result, no control id.
	e2 := rep.Events[2]
	if !e2.Legacy {
		t.Errorf("e2 should be legacy")
	}
	if e2.Note == "" {
		t.Errorf("e2 missing legacy note")
	}
	if e2.Result != "executed (legacy row, no rationale)" {
		t.Errorf("e2.Result = %q", e2.Result)
	}
	if e2.ControlID != "" {
		t.Errorf("e2 should have no control_id, got %q", e2.ControlID)
	}
}

// TestRenderTaskReport_Empty ensures a zero-entry render is well-formed (the
// handler returns 404 before this, but the renderer must not panic).
func TestRenderTaskReport_Empty(t *testing.T) {
	rep := RenderTaskReport("acme", "chain-empty", nil, time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC))
	if rep.EventCount != 0 {
		t.Errorf("EventCount = %d, want 0", rep.EventCount)
	}
	if rep.Events == nil {
		t.Errorf("Events should be an empty slice, not nil (clean JSON [])")
	}
}
