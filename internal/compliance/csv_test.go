package compliance

import (
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/governance"
)

// TestToCSV_Shape verifies the general-format CSV: a fixed header row, one row
// per event in order, correct column mapping, bool rendering, and RFC-4180
// quoting of values that contain commas.
func TestToCSV_Shape(t *testing.T) {
	scanRat := governance.ScannerBlock("Stripe Key", "params.body", "")
	// Force a comma into a field to prove CSV quoting/escaping is correct.
	scanRat.Summary = "Blocked secret, do not retry"

	entries := []audit.AuditEntry{
		{
			Timestamp: "2026-05-28T10:00:00Z",
			Event:     audit.EventSecretBlocked,
			AgentID:   "bot-1",
			Action:    "charge_card",
			Rationale: &scanRat,
		},
		{
			Timestamp: "2026-05-28T10:02:00Z",
			Event:     audit.EventActionExecuted,
			AgentID:   "bot-1",
			Action:    "noop",
			Result:    "executed (legacy)",
		},
	}

	rep := RenderAgentDateReport("acme", "bot-1", "2026-05-28", entries, time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC))
	raw, err := ToCSV(rep)
	if err != nil {
		t.Fatalf("ToCSV: %v", err)
	}

	// Round-trip parse — proves the output is valid, well-quoted CSV.
	recs, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(recs) != 3 { // header + 2 events
		t.Fatalf("got %d records, want 3 (header + 2 events)", len(recs))
	}

	// Header must match the documented column order exactly.
	header := recs[0]
	if len(header) != len(csvColumns) {
		t.Fatalf("header has %d cols, want %d", len(header), len(csvColumns))
	}
	for i, c := range csvColumns {
		if header[i] != c {
			t.Errorf("header[%d] = %q, want %q", i, header[i], c)
		}
	}
	idx := func(name string) int {
		for i, c := range csvColumns {
			if c == name {
				return i
			}
		}
		t.Fatalf("unknown column %q", name)
		return -1
	}

	// Row 1: structured scanner block.
	r1 := recs[1]
	if r1[idx("control_id")] != "GOV-D-02" {
		t.Errorf("row1 control_id = %q, want GOV-D-02", r1[idx("control_id")])
	}
	if r1[idx("layer")] != "scanner" || r1[idx("verdict")] != "BLOCKED" {
		t.Errorf("row1 layer/verdict = %q/%q", r1[idx("layer")], r1[idx("verdict")])
	}
	if r1[idx("summary")] != "Blocked secret, do not retry" {
		t.Errorf("row1 summary lost comma content: %q", r1[idx("summary")])
	}
	if r1[idx("legacy")] != "false" {
		t.Errorf("row1 legacy = %q, want false", r1[idx("legacy")])
	}

	// Row 2: legacy fallback.
	r2 := recs[2]
	if r2[idx("legacy")] != "true" {
		t.Errorf("row2 legacy = %q, want true", r2[idx("legacy")])
	}
	if r2[idx("result")] != "executed (legacy)" {
		t.Errorf("row2 result = %q", r2[idx("result")])
	}
	if r2[idx("control_id")] != "" {
		t.Errorf("row2 control_id = %q, want empty", r2[idx("control_id")])
	}
}

// TestToCSV_AttestationCommentBlock verifies that when a report carries an
// attestation, ToCSV prepends a `#`-comment metadata block AND the event table
// below it still parses cleanly when the reader skips comments.
func TestToCSV_AttestationCommentBlock(t *testing.T) {
	entries := []audit.AuditEntry{
		{Timestamp: "2026-05-28T10:00:00Z", Event: audit.EventActionExecuted, AgentID: "bot-1", Action: "noop", Result: "ok"},
	}
	rep := RenderAgentDateReport("acme", "bot-1", "2026-05-28", entries, time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC))
	rep.Attestation = &Attestation{
		ChainIntact:           true,
		RowsVerified:          7,
		SigningKeyFingerprint: "deadbeefcafe1234",
		VerifiedAt:            "2026-05-28T12:00:00Z",
	}

	raw, err := ToCSV(rep)
	if err != nil {
		t.Fatalf("ToCSV: %v", err)
	}
	out := string(raw)

	for _, want := range []string{
		"# Kernel Compliance Report",
		"# scope: agent",
		"# attestation.chain_intact: true",
		"# attestation.rows_verified: 7",
		"# attestation.signing_key_fingerprint: deadbeefcafe1234",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("CSV missing comment line %q\n---\n%s", want, out)
		}
	}
	// An intact chain must NOT emit a first_bad_seq line.
	if strings.Contains(out, "first_bad_seq") {
		t.Errorf("intact attestation should omit first_bad_seq:\n%s", out)
	}

	// The table below the comment block must still parse when comments are
	// skipped, yielding header + 1 event row.
	rdr := csv.NewReader(strings.NewReader(out))
	rdr.Comment = '#'
	recs, err := rdr.ReadAll()
	if err != nil {
		t.Fatalf("parse CSV with comments skipped: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2 (header + 1 event)", len(recs))
	}
	if recs[0][0] != "timestamp" {
		t.Errorf("header[0] = %q, want timestamp", recs[0][0])
	}
}

// TestRenderAgentDateReport_Header locks the agent-scope identifiers.
func TestRenderAgentDateReport_Header(t *testing.T) {
	rep := RenderAgentDateReport("acme", "bot-9", "2026-05-28", nil, time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC))
	if rep.Scope != "agent" {
		t.Errorf("Scope = %q, want agent", rep.Scope)
	}
	if rep.AgentID != "bot-9" || rep.Date != "2026-05-28" {
		t.Errorf("agent/date = %q/%q", rep.AgentID, rep.Date)
	}
	if rep.ID != "" {
		t.Errorf("ID should be empty for agent scope, got %q", rep.ID)
	}
	if rep.Format != FormatGeneral {
		t.Errorf("Format = %q, want general", rep.Format)
	}
}
