package compliance

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// testCtx returns a fresh background context. Kept as a one-liner so unit
// tests stay readable.
func testCtx() context.Context { return context.Background() }

// TestUnderwriter_RegulatoryReferences_NoArt17 pins the DORA citation
// correction (Sprint 04 spec §7 item 6): the underwriter preamble carries
// Art. 11 as the ICT risk-management framework anchor, NOT Art. 17 (which is
// the incident-reporting RTS notification path). Regression-pin so a future
// "let me re-add the canonical DORA anchor" PR doesn't quietly bring Art. 17
// back into the preamble.
func TestUnderwriter_RegulatoryReferences_NoArt17(t *testing.T) {
	refs := underwriterRegulatoryReferences
	if len(refs) != 4 {
		t.Fatalf("want 4 regulatory references, got %d: %v", len(refs), refs)
	}
	for _, r := range refs {
		if strings.Contains(r, "Art. 17") || strings.Contains(r, "Article 17") {
			t.Errorf("regulatory reference still contains Art. 17 — should be Art. 11: %q", r)
		}
	}
	if !strings.Contains(refs[0], "DORA Art. 11") {
		t.Errorf("first reference must anchor on DORA Art. 11 (ICT RM framework), got %q", refs[0])
	}
}

// TestSummariseEscalations counts each outcome bucket. The §3.3 header line
// ("14 occurred, 1 failed (TTL), 2 failed (override), 0 pending") is built
// from this summary, so a miscount here is a mis-rendered headline.
func TestSummariseEscalations(t *testing.T) {
	rows := []RequiredEscalationRow{
		{Outcome: "occurred"},
		{Outcome: "occurred"},
		{Outcome: "failed_ttl"},
		{Outcome: "failed_override"},
		{Outcome: "failed_override"},
		{Outcome: "failed_override"},
		{Outcome: "pending"},
		{Outcome: ""}, // unknown → defaults to pending bucket
	}
	got := summariseEscalations(rows)
	if got.Occurred != 2 {
		t.Errorf("occurred: want 2, got %d", got.Occurred)
	}
	if got.FailedTTL != 1 {
		t.Errorf("failed_ttl: want 1, got %d", got.FailedTTL)
	}
	if got.FailedOverride != 3 {
		t.Errorf("failed_override: want 3, got %d", got.FailedOverride)
	}
	if got.Pending != 2 {
		t.Errorf("pending: want 2, got %d", got.Pending)
	}
}

// TestScanRegulatoryAnchor checks that the renderer can decode the three
// shapes a regulatory_anchor scan can return: a native []string (from
// pq.StringArray), a Postgres text-array literal []byte ("{a,b,c}"), and
// nil/empty.
func TestScanRegulatoryAnchor(t *testing.T) {
	tests := []struct {
		name string
		in   interface{}
		want []string
	}{
		{"nil", nil, nil},
		{"empty literal", []byte("{}"), nil},
		{"single", []byte("{eu-ai-act:art-14}"), []string{"eu-ai-act:art-14"}},
		{"multiple", []byte("{eu-ai-act:art-14,dora:art-11}"), []string{"eu-ai-act:art-14", "dora:art-11"}},
		{"native", []string{"a", "b"}, []string{"a", "b"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scanRegulatoryAnchor(tc.in)
			if !equalSlices(got, tc.want) {
				t.Errorf("in=%v: want %v, got %v", tc.in, tc.want, got)
			}
		})
	}
}

func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestWriteUnderwriterNDJSON enforces the §6-shape NDJSON contract:
// one JSON object per line, no array wrapper, no commas between objects,
// each line independently parseable. Mirrors the audit-stream contract.
func TestWriteUnderwriterNDJSON(t *testing.T) {
	r := UnderwriterReport{
		Scope:       "agent",
		Format:      FormatUnderwriter,
		CustomerID:  "cust-A",
		AgentID:     "bot-1",
		PeriodStart: "2026-05-01T00:00:00Z",
		PeriodEnd:   "2026-06-01T00:00:00Z",
		GeneratedAt: "2026-06-11T12:00:00Z",
		Preamble: UnderwriterPreamble{
			Title:                "Underwriter Audit Export — AI Agent Governance Evidence",
			FormatVersion:        UnderwriterFormatVersion,
			RegulatoryReferences: underwriterRegulatoryReferences,
			Disclaimer:           underwriterDisclaimer,
		},
		RequiredEscalation: EscalationSection{
			Summary: EscalationOutcomeSummary{Occurred: 1, FailedTTL: 1},
			Rows: []RequiredEscalationRow{
				{DecisionID: "dec-1", AgentID: "bot-1", Outcome: "occurred",
					EscalationRequiredAt: "2026-05-15T10:00:00Z"},
				{DecisionID: "dec-2", AgentID: "bot-1", Outcome: "failed_ttl",
					EscalationRequiredAt: "2026-05-16T11:00:00Z"},
			},
		},
		AggregatedMetrics: AggregatedMetrics{
			CustomerID:   "cust-A",
			AgentID:      "bot-1",
			WindowBy:     string(WindowByAgent),
			TotalActions: 1247,
			AllowCount:   1152,
		},
	}

	var buf bytes.Buffer
	if err := WriteUnderwriterNDJSON(&buf, r); err != nil {
		t.Fatalf("WriteUnderwriterNDJSON: %v", err)
	}

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	// preamble + summary + 2 rows + metrics = 5 lines
	if len(lines) != 5 {
		t.Fatalf("want 5 NDJSON lines, got %d:\n%s", len(lines), buf.String())
	}

	// Every line independently parseable as one JSON object. NO trailing
	// comma. NO array wrapper.
	for i, line := range lines {
		if line == "" {
			t.Errorf("line %d empty (NDJSON forbids blank lines between records)", i)
		}
		if strings.HasSuffix(line, ",") {
			t.Errorf("line %d has trailing comma — NDJSON forbids it: %q", i, line)
		}
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Errorf("line %d not valid JSON: %q (err=%v)", i, line, err)
		}
		// Every line carries a kind discriminator.
		if _, ok := obj["kind"]; !ok {
			t.Errorf("line %d missing `kind` discriminator: %q", i, line)
		}
	}

	// Discriminator ordering: preamble first, summary, rows, metrics.
	got := make([]string, len(lines))
	for i, line := range lines {
		var obj struct{ Kind string }
		_ = json.Unmarshal([]byte(line), &obj)
		got[i] = obj.Kind
	}
	want := []string{"preamble", "required_escalation_summary", "required_escalation_row", "required_escalation_row", "aggregated_metrics"}
	if !equalSlices(got, want) {
		t.Errorf("kind order mismatch: want %v, got %v", want, got)
	}
}

// TestMarshalUnderwriterJSON sanity-checks the JSON envelope: the
// attestation block round-trips, the format version is the v1 constant,
// the period dates are RFC3339 UTC.
func TestMarshalUnderwriterJSON(t *testing.T) {
	att := &Attestation{
		ChainIntact:           true,
		RowsVerified:          1247,
		SigningKeyFingerprint: "ed25519:aabbccdd",
		VerifiedAt:            "2026-06-11T12:00:00Z",
	}
	r := UnderwriterReport{
		Scope:       "agent",
		Format:      FormatUnderwriter,
		CustomerID:  "cust-A",
		AgentID:     "bot-1",
		PeriodStart: "2026-05-01T00:00:00Z",
		PeriodEnd:   "2026-06-01T00:00:00Z",
		GeneratedAt: "2026-06-11T12:00:00Z",
		Preamble: UnderwriterPreamble{
			FormatVersion:        UnderwriterFormatVersion,
			RegulatoryReferences: underwriterRegulatoryReferences,
			Attestation:          att,
			Disclaimer:           underwriterDisclaimer,
		},
	}
	b, err := MarshalUnderwriterJSON(r)
	if err != nil {
		t.Fatalf("MarshalUnderwriterJSON: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"format_version": "underwriter-v1"`) {
		t.Errorf("format_version missing or wrong: %s", s)
	}
	if !strings.Contains(s, `"signing_key_fingerprint": "ed25519:aabbccdd"`) {
		t.Errorf("attestation block dropped (regression of §9 invariant): %s", s)
	}
	if strings.Contains(s, "Art. 17") {
		t.Errorf("DORA Art. 17 in rendered JSON — relabel regression: %s", s)
	}
	// Round-trip back to struct.
	var back UnderwriterReport
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if back.Preamble.Attestation == nil || !back.Preamble.Attestation.ChainIntact {
		t.Errorf("attestation didn't round-trip: %+v", back.Preamble.Attestation)
	}
}

// TestRenderRequiredEscalationEvidence_EmptyCustomer is the lessons.md #50
// + #53 guard at the entry: a caller with no customer scope gets an empty
// slice, NOT a 403, NOT a blanket scan.
func TestRenderRequiredEscalationEvidence_EmptyCustomer(t *testing.T) {
	rows, err := RenderRequiredEscalationEvidence(testCtx(), nil, "", "bot-1",
		time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Errorf("empty customer should return nil err, got %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("empty customer should return empty rows, got %d", len(rows))
	}
}

// TestRenderAggregatedMetrics_EmptyCustomer mirrors the above for the
// metrics primitive.
func TestRenderAggregatedMetrics_EmptyCustomer(t *testing.T) {
	m, err := RenderAggregatedMetrics(testCtx(), nil, "", "bot-1",
		time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), WindowByAgent)
	if err != nil {
		t.Errorf("empty customer should return nil err, got %v", err)
	}
	if m.TotalActions != 0 {
		t.Errorf("empty customer should return zero counts, got %d", m.TotalActions)
	}
	if m.WindowBy != string(WindowByAgent) {
		t.Errorf("windowBy must round-trip even for zero result: got %q", m.WindowBy)
	}
}

// TestRenderAggregatedMetrics_BadWindowBy guards against a typo'd windowBy
// (e.g. "Agent" vs "agent") silently producing the wrong query shape.
func TestRenderAggregatedMetrics_BadWindowBy(t *testing.T) {
	_, err := RenderAggregatedMetrics(testCtx(), nil, "cust-A", "bot-1",
		time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), WindowBy("oops"))
	if err == nil {
		t.Fatal("unknown windowBy should return an error, got nil")
	}
	if !strings.Contains(err.Error(), "windowBy") {
		t.Errorf("error should name the invalid windowBy, got %q", err)
	}
}
