// Package compliance renders audit chains into customer-facing compliance
// export reports (Feature 2). This slice implements the `general` format only:
// a jurisdiction-neutral superset that flattens each audit event together with
// its structured governance.Rationale (control_id, layer, verdict, matched
// field, remediation, OWASP / EU AI Act mappings) and the human approver on
// manual decisions. The jurisdiction-specific formats (CPO specs pending) and
// the cryptographic attestation header (needs audit.VerifyChain, landing
// separately) are deliberately NOT here yet — see ADR-0003 implementation
// order.
package compliance

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/onkernel/kernel/internal/audit"
)

// FormatGeneral is the only export format implemented in this slice.
const FormatGeneral = "general"

// Report is a compliance export for a single task (audit chain). Attestation
// is intentionally absent in this slice; it will be added as a separate
// top-level field once chain verification ships, without changing the Events
// shape below.
type Report struct {
	Scope       string `json:"scope"`        // "task" | "agent"
	ID          string `json:"id,omitempty"` // chain_id (task scope)
	Format      string `json:"format"`       // "general"
	CustomerID  string `json:"customer_id"`  // owning tenant (from JWT)
	GeneratedAt string `json:"generated_at"` // RFC3339, UTC

	// Agent-scope identifiers (omitted for task scope).
	AgentID string `json:"agent_id,omitempty"`
	Date    string `json:"date,omitempty"` // YYYY-MM-DD (UTC day)

	// Attestation is the cryptographic integrity proof for the customer's
	// audit chain at report time. Nil when verification wasn't run (e.g. a
	// renderer used directly in a unit test); the handler always sets it.
	Attestation *Attestation `json:"attestation,omitempty"`

	EventCount int           `json:"event_count"`
	Events     []ReportEvent `json:"events"`
}

// Attestation is the tamper-evidence header embedded in a compliance report.
// It attests the integrity of the report's customer's whole signed audit chain
// (not just the rows shown): a verifier re-computed every chain hash and
// Ed25519 signature. chain_intact=false means a row was mutated, deleted, or
// reordered — first_bad_seq points at the earliest break.
type Attestation struct {
	ChainIntact           bool   `json:"chain_intact"`
	FirstBadSeq           int64  `json:"first_bad_seq,omitempty"` // omitted when intact
	RowsVerified          int    `json:"rows_verified"`
	SigningKeyFingerprint string `json:"signing_key_fingerprint"`
	VerifiedAt            string `json:"verified_at"` // RFC3339, UTC
}

// ReportEvent is one audit row flattened for the general format. Rationale
// fields are populated when the row carries a structured rationale; otherwise
// Legacy is true and the row degrades to event + result text.
type ReportEvent struct {
	Timestamp string `json:"timestamp"`
	Event     string `json:"event"`
	AgentID   string `json:"agent_id,omitempty"`
	Action    string `json:"action,omitempty"`

	// Structured Decision Rationale (present when the row has one).
	ControlID    string `json:"control_id,omitempty"`
	ControlName  string `json:"control_name,omitempty"`
	Layer        string `json:"layer,omitempty"`
	Verdict      string `json:"verdict,omitempty"`
	MatchedField string `json:"matched_field,omitempty"`
	MatchedHint  string `json:"matched_hint,omitempty"` // already-redacted preview
	Summary      string `json:"summary,omitempty"`
	Remediation  string `json:"remediation,omitempty"`
	OWASP        string `json:"owasp,omitempty"`
	EUAIAct      string `json:"eu_ai_act,omitempty"`

	// Provenance for manual (human) decisions.
	DecisionSource string `json:"decision_source,omitempty"`
	Approver       string `json:"approver,omitempty"`

	// Legacy fallback: rows written before structured rationale shipped have
	// no rationale, so the report carries the raw result text plus a note.
	Result string `json:"result,omitempty"`
	Legacy bool   `json:"legacy,omitempty"`
	Note   string `json:"note,omitempty"`
}

// RenderTaskReport builds the general-format report for a chain's entries.
// `entries` is expected in chronological order (audit store returns them
// ASC by created_at); the renderer preserves that order. `generatedAt` is
// injected so the output is deterministic for tests.
func RenderTaskReport(customerID, chainID string, entries []audit.AuditEntry, generatedAt time.Time) Report {
	return Report{
		Scope:       "task",
		ID:          chainID,
		Format:      FormatGeneral,
		CustomerID:  customerID,
		GeneratedAt: generatedAt.UTC().Format(time.RFC3339),
		EventCount:  len(entries),
		Events:      buildReportEvents(entries),
	}
}

// RenderAgentDateReport builds the general-format report for one agent's
// events on one UTC calendar day. Same flattening as the task report; only the
// scope identifiers differ (agent_id + date instead of a chain id).
func RenderAgentDateReport(customerID, agentID, date string, entries []audit.AuditEntry, generatedAt time.Time) Report {
	return Report{
		Scope:       "agent",
		Format:      FormatGeneral,
		CustomerID:  customerID,
		GeneratedAt: generatedAt.UTC().Format(time.RFC3339),
		AgentID:     agentID,
		Date:        date,
		EventCount:  len(entries),
		Events:      buildReportEvents(entries),
	}
}

// buildReportEvents flattens audit rows into the general-format event shape,
// preserving input order. Rows with a structured rationale carry the full
// control detail; legacy (NULL-rationale) rows fall back to event + result
// text with a note. Shared by every scope's renderer.
func buildReportEvents(entries []audit.AuditEntry) []ReportEvent {
	events := make([]ReportEvent, 0, len(entries))
	for _, e := range entries {
		re := ReportEvent{
			Timestamp: e.Timestamp,
			Event:     string(e.Event),
			AgentID:   e.AgentID,
			Action:    e.Action,
			// Approver identity is meaningful on manual decisions; carry the
			// provenance whenever it's set.
			DecisionSource: e.DecisionSource,
			Approver:       e.Approver,
		}

		if e.Rationale != nil {
			r := e.Rationale
			re.ControlID = r.ControlID
			re.ControlName = r.ControlName
			re.Layer = r.Layer
			re.Verdict = r.Verdict
			re.MatchedField = r.MatchedField
			re.MatchedHint = r.MatchedHint
			re.Summary = r.Summary
			re.Remediation = r.Remediation
			re.OWASP = r.OWASP
			re.EUAIAct = r.EUAIAct
		} else {
			// Legacy row (pre-rationale). Degrade gracefully to the raw
			// result text so the chain is still fully represented.
			re.Legacy = true
			re.Note = "legacy: no structured rationale (event predates ADR-0002)"
			re.Result = resultText(e.Result)
		}

		events = append(events, re)
	}
	return events
}

// resultText renders an audit entry's Result (interface{}) as a string for the
// legacy fallback. Strings pass through; structured results are JSON-encoded.
func resultText(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	if b, err := json.Marshal(v); err == nil {
		return string(b)
	}
	return fmt.Sprintf("%v", v)
}
