// Underwriter audit-export renderer (Sprint 04, spec
// kernel-docs/engineering/specs/underwriter-audit-export-v1.md §0–§7).
//
// The underwriter format is a presentation transform over the canonical
// audit_events + pending_approvals tables. NO new schema, NO new pipeline.
// The renderer projects rows we already capture into the field shape AI-
// liability insurers (Munich Re aiSure, Armilla Vanguard AI at Lloyd's,
// Coalition) tarify on: per-decision evidence, required-escalation outcomes,
// aggregated loss-frequency metrics, and tamper-evident chain attestation.
//
// SCHEMA REALITY — read before changing any query.
// The spec ships illustrative SQL written against an idealised schema. PSE
// verified every column against the live migrations + internal/audit/pg_store.go
// (handoff: kernel-docs/engineering/handoffs/sprint-04-demo-sse-backend-2026-06-11.md).
// SEVEN spec column references don't exist as written; the underlying data
// does, but under different shapes. The corrected mapping enforced here:
//
//   - audit_events.verdict is hardcoded '' on INSERT (pg_store.go:169).
//     Filter on the event column. REQUIRE_HUMAN ⇔ event='escalated'.
//   - 'hitl_resolved' is not an event. Resolutions are 'approved'/'rejected'.
//   - audit_events.parent_audit_id does not exist; join resolution↔escalation
//     on chain_id (both rows share the session chain_id).
//   - pending_approvals has no decision_source; detect admin overrides on the
//     audit_events row (decision_source='admin').
//   - audit_events.summary / policy_version_id are not columns; they live in
//     rationale JSONB (rationale->>'summary'; policy_version_id is not
//     persisted today, so it ships empty).
//   - approver column is `approver`, not `approver_email`.
//
// Cross-tenant pin (lessons.md #50): customer_id = $1 in EVERY CTE/subquery,
// on BOTH sides of every join. Forged inputs return empty results, NOT 403
// (lessons.md #53 — customer-existence info leak via 403).
//
// Reconciliation result column (spec §2.3 last row): ships empty until PSE's
// execution-verification work (kernel-docs/engineering/specs/execution-
// verification-v1.md) lands the linkage field. Wired now so the column slot
// exists in the projection.
package compliance

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// FormatUnderwriter is the spec §0 format identifier.
const FormatUnderwriter = "underwriter"

// UnderwriterFormatVersion is the preamble's format_version string. v1 is the
// initial shipping shape; bump on any backwards-incompatible field rename.
const UnderwriterFormatVersion = "underwriter-v1"

// UnderwriterPreamble carries the spec §2.1 fixed header. Mirrors the JSON
// shape an underwriter / broker reviews on receipt.
type UnderwriterPreamble struct {
	Title                string                 `json:"title"`
	Framing              string                 `json:"framing"`
	FormatVersion        string                 `json:"format_version"`
	RegulatoryReferences []string               `json:"regulatory_references"`
	SystemIdentification map[string]interface{} `json:"system_identification"`
	Attestation          *Attestation           `json:"attestation,omitempty"`
	Disclaimer           string                 `json:"disclaimer"`
}

// RequiredEscalationRow is the §3 projection per row: one required escalation
// with its resolution outcome and (when present) the resolver identity. CSV
// column order from §3.3: decision_id, escalation_required_at, action,
// outcome, resolver_email, resolved_at, override_source, summary,
// regulatory_anchor. NDJSON serialisation honours this struct order.
type RequiredEscalationRow struct {
	DecisionID            string   `json:"decision_id"`
	AgentID               string   `json:"agent_id"`
	ChainID               string   `json:"chain_id,omitempty"`
	EscalationRequiredAt  string   `json:"escalation_required_at"` // RFC3339 UTC
	Action                string   `json:"action,omitempty"`
	Outcome               string   `json:"outcome"` // occurred|failed_ttl|failed_override|pending
	ResolverEmail         string   `json:"resolver_email,omitempty"`
	ResolvedAt            string   `json:"resolved_at,omitempty"`
	OverrideSource        string   `json:"override_source,omitempty"` // "admin" when failed_override
	PendingStatus         string   `json:"pending_status,omitempty"`
	ResolverVerdict       string   `json:"resolver_verdict,omitempty"`
	Summary               string   `json:"summary,omitempty"`
	PolicyVersionID       string   `json:"policy_version_id,omitempty"` // empty until persisted in rationale
	RegulatoryAnchor      []string `json:"regulatory_anchor,omitempty"`
	// ReconciliationResult is populated from execution_reconciled.result (or
	// rationale->>'result' on the linked reconciliation row) once PSE's
	// execution-verification work lands. Wired now; empty for every row
	// until that PR merges.
	ReconciliationResult string `json:"reconciliation_result,omitempty"`
}

// EscalationOutcomeSummary is the §3.3 header counts. Drives the section
// header line ("14 occurred, 1 failed (TTL), 2 failed (override), 0 pending").
type EscalationOutcomeSummary struct {
	Occurred       int64 `json:"occurred"`
	FailedTTL      int64 `json:"failed_ttl"`
	FailedOverride int64 `json:"failed_override"`
	Pending        int64 `json:"pending"`
}

// UnderwriterReport is the JSON envelope returned by RenderUnderwriterReport.
// Mirrors the `Report` shape used by the general renderer (same attestation
// field, same scope/id/customer_id triad), with the underwriter-specific
// preamble + section blocks the spec mandates.
type UnderwriterReport struct {
	Scope         string                   `json:"scope"`        // "agent"
	Format        string                   `json:"format"`       // "underwriter"
	CustomerID    string                   `json:"customer_id"`
	AgentID       string                   `json:"agent_id"`
	PeriodStart   string                   `json:"period_start"` // RFC3339 UTC
	PeriodEnd     string                   `json:"period_end"`   // RFC3339 UTC
	GeneratedAt   string                   `json:"generated_at"`
	Preamble      UnderwriterPreamble      `json:"preamble"`
	RequiredEscalation EscalationSection   `json:"required_escalation_evidence"`
	AggregatedMetrics  AggregatedMetrics   `json:"aggregated_metrics"`
}

// EscalationSection is the §3 rendered block: summary counts + the per-row
// projection in chronological order.
type EscalationSection struct {
	Summary EscalationOutcomeSummary `json:"summary"`
	Rows    []RequiredEscalationRow  `json:"rows"`
}

// UnderwriterQueryer is the narrow read-only DB surface the renderer needs.
// Implemented by *sql.DB (and a fake in tests so the renderer can be unit-
// tested without spinning a Postgres container).
type UnderwriterQueryer interface {
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
}

// underwriterDisclaimer is verbatim §2.1 disclaimer text. Locked phrasing —
// every export carries it character-for-character.
const underwriterDisclaimer = "Kernel evidences the control of the action, not the statistical quality of the model. Bias testing, model drift monitoring, and fairness metrics are MLOps/MRM territory and are not captured here. This export reflects Kernel's per-decision governance record under the cited regulatory frameworks; it is not an insurance attestation, an audit certification, or a Kernel guarantee of customer outcome. Underwriting and claim adjudication remain the carrier's process."

// underwriterRegulatoryReferences is the §2.1 fixed anchor set. Notably NOT
// DORA Art. 17 — that's incident reporting (separate product, RTS template).
// Audit-trail evidence anchors are DORA Arts. 5–16 plus the ICT risk-
// management framework anchor (Art. 11), plus EU AI Act record-keeping
// (Art. 12) + human oversight (Art. 14).
var underwriterRegulatoryReferences = []string{
	"DORA Art. 11 (ICT risk management framework)",
	"DORA Arts. 5–16 (ICT governance + risk + incident detection)",
	"EU AI Act Art. 12 (record-keeping)",
	"EU AI Act Art. 14 (human oversight)",
}

// RenderRequiredEscalationEvidence executes the §3 projection. customer_id is
// pinned in every CTE without exception. Joins escalation↔resolution on
// chain_id (NOT parent_audit_id — that column doesn't exist today).
//
// Outcome derivation:
//
//	occurred       — a resolution row (event in {'approved','rejected'}) shares
//	                 the escalation's chain_id.
//	failed_ttl     — no resolution, and the linked pending_approvals row is
//	                 'expired'.
//	failed_override— no resolution, but an admin-decision audit row
//	                 (decision_source='admin') shares the chain_id.
//	pending        — none of the above (still within TTL at export time, or
//	                 window edge case).
//
// Rows ordered by escalation_required_at ASC.
func RenderRequiredEscalationEvidence(
	ctx context.Context,
	db UnderwriterQueryer,
	customerID, agentID string,
	periodStart, periodEnd time.Time,
) ([]RequiredEscalationRow, error) {
	if customerID == "" {
		// Defense-in-depth: the WHERE pin is meaningless without a customer.
		// Empty slice — never blanket-scan, never panic. Matches lessons.md
		// #53 (customer-existence info leak via 403): an empty caller gets
		// an empty result.
		return nil, nil
	}
	// NOTE on the cross-tenant pin: customer_id = $1 appears in EVERY CTE
	// below — escalations, resolutions, overrides, pending. Removing it
	// from any one of them is a cross-tenant leak the moment a row joins.
	// QA's TestUnderwriter_CrossTenant exists to regression-pin this.
	const query = `
WITH escalations AS (
  SELECT
    ae.id              AS decision_id,
    ae.agent_id        AS agent_id,
    ae.chain_id        AS chain_id,
    ae.created_at      AS escalation_required_at,
    ae.action          AS action,
    ae.regulatory_anchor AS regulatory_anchor,
    COALESCE(ae.rationale->>'summary', '')          AS summary,
    COALESCE(ae.rationale->>'policy_version_id','') AS policy_version_id
  FROM audit_events ae
  WHERE ae.customer_id = $1
    AND ae.agent_id    = $2
    AND ae.event       = 'escalated'
    AND ae.created_at BETWEEN $3 AND $4
    AND ae.chain_id IS NOT NULL
    AND ae.chain_id <> ''
),
resolutions AS (
  SELECT
    ae.chain_id        AS chain_id,
    ae.id              AS resolution_id,
    ae.created_at      AS resolved_at,
    ae.approver        AS approver,
    ae.event           AS event,
    ae.decision_source AS decision_source
  FROM audit_events ae
  WHERE ae.customer_id = $1
    AND ae.event       IN ('approved','rejected')
),
overrides AS (
  -- Admin-override detection lives on audit_events (pending_approvals has
  -- no decision_source column). An admin override writes a row with
  -- decision_source='admin' AGAINST THE SAME chain_id as the escalation.
  SELECT
    ae.chain_id        AS chain_id,
    ae.decision_source AS decision_source,
    ae.approver        AS approver
  FROM audit_events ae
  WHERE ae.customer_id    = $1
    AND ae.decision_source = 'admin'
),
pending AS (
  SELECT
    pa.chain_id        AS chain_id,
    pa.status          AS status
  FROM pending_approvals pa
  WHERE pa.customer_id = $1
)
SELECT
  e.decision_id,
  e.agent_id,
  e.chain_id,
  e.escalation_required_at,
  COALESCE(e.action, ''),
  e.regulatory_anchor,
  e.summary,
  e.policy_version_id,
  CASE
    WHEN r.resolution_id IS NOT NULL THEN 'occurred'
    WHEN p.status        = 'expired' THEN 'failed_ttl'
    WHEN o.decision_source = 'admin' THEN 'failed_override'
    ELSE 'pending'
  END AS outcome,
  COALESCE(r.resolved_at, e.escalation_required_at) AS resolved_at,
  r.resolution_id IS NOT NULL AS has_resolution,
  COALESCE(r.approver, ''),
  COALESCE(r.event, ''),
  COALESCE(p.status, ''),
  COALESCE(o.decision_source, '')
FROM escalations e
LEFT JOIN resolutions r ON r.chain_id = e.chain_id
LEFT JOIN overrides   o ON o.chain_id = e.chain_id
LEFT JOIN pending     p ON p.chain_id = e.chain_id
ORDER BY e.escalation_required_at ASC
`
	rows, err := db.QueryContext(ctx, query, customerID, agentID, periodStart.UTC(), periodEnd.UTC())
	if err != nil {
		return nil, fmt.Errorf("underwriter: required-escalation query: %w", err)
	}
	defer rows.Close()

	var out []RequiredEscalationRow
	for rows.Next() {
		var (
			row              RequiredEscalationRow
			chainID          sql.NullString
			ts               time.Time
			resolvedAt       time.Time
			hasResolution    bool
			anchors          []byte // pq.StringArray scans into a []string; we don't depend on lib/pq here, so read as JSON-compatible text array via Postgres array-to-json. See note below.
			_                = anchors
		)
		// We deliberately scan regulatory_anchor through pq.StringArray to
		// avoid coupling this file to lib/pq's array type. The audit pkg
		// already imports lib/pq; reuse its scan helper through the
		// underlying *sql.Rows scan. For test fakes we accept a JSON-array
		// text representation too — see scanRegulatoryAnchor.
		var rawAnchors interface{}
		if err := rows.Scan(
			&row.DecisionID,
			&row.AgentID,
			&chainID,
			&ts,
			&row.Action,
			&rawAnchors,
			&row.Summary,
			&row.PolicyVersionID,
			&row.Outcome,
			&resolvedAt,
			&hasResolution,
			&row.ResolverEmail,
			&row.ResolverVerdict,
			&row.PendingStatus,
			&row.OverrideSource,
		); err != nil {
			return nil, fmt.Errorf("underwriter: scan: %w", err)
		}
		if chainID.Valid {
			row.ChainID = chainID.String
		}
		row.EscalationRequiredAt = ts.UTC().Format(time.RFC3339)
		if hasResolution {
			row.ResolvedAt = resolvedAt.UTC().Format(time.RFC3339)
		} else {
			// resolved_at COALESCEd to escalation_required_at for the SQL
			// shape; surface nothing when there was no resolution.
			row.ResolvedAt = ""
		}
		row.RegulatoryAnchor = scanRegulatoryAnchor(rawAnchors)
		// failed_override → override_source set; otherwise empty.
		if row.Outcome != "failed_override" {
			row.OverrideSource = ""
		}
		// pending_status is informational only when outcome=pending or
		// failed_ttl; clear it on resolved/overridden rows for noise.
		if row.Outcome == "occurred" || row.Outcome == "failed_override" {
			row.PendingStatus = ""
		}
		// resolver_verdict is only meaningful when a resolution row exists.
		if !hasResolution {
			row.ResolverVerdict = ""
		}
		// reconciliation_result wires later (PSE execution-verification PR);
		// ships empty until then.
		row.ReconciliationResult = ""
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("underwriter: row iter: %w", err)
	}
	return out, nil
}

// scanRegulatoryAnchor accepts either a []byte (Postgres text-array literal
// like '{a,b,c}') or a []string slice (pq.StringArray) or nil and returns a
// []string. Keeps the renderer query independent of lib/pq's concrete type
// so the test fake can hand back native []string.
func scanRegulatoryAnchor(v interface{}) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case []string:
		return t
	case []byte:
		s := string(t)
		// Postgres array literal: {a,b,c} or {}. Strip braces, split on
		// comma, trim. Empty → nil.
		if len(s) < 2 || s == "{}" {
			return nil
		}
		s = s[1 : len(s)-1]
		if s == "" {
			return nil
		}
		parts := splitCSV(s)
		return parts
	case string:
		if len(t) < 2 || t == "{}" {
			return nil
		}
		return splitCSV(t[1 : len(t)-1])
	}
	return nil
}

func splitCSV(s string) []string {
	out := []string{}
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// summariseEscalations folds per-row outcomes into the §3.3 header counts.
func summariseEscalations(rows []RequiredEscalationRow) EscalationOutcomeSummary {
	var s EscalationOutcomeSummary
	for _, r := range rows {
		switch r.Outcome {
		case "occurred":
			s.Occurred++
		case "failed_ttl":
			s.FailedTTL++
		case "failed_override":
			s.FailedOverride++
		default:
			s.Pending++
		}
	}
	return s
}

// RenderUnderwriterReport builds the JSON envelope (UnderwriterReport) for a
// per-agent per-window export. The attestation block is passed in by the
// handler (read-only projection over the chain — never re-hashed, never
// re-signed; §9 invariant).
//
// retentionWindow surfaces the customer's actual configured retention window
// per §5; the handler computes it from the customer's tier. Pass an empty
// map for unit tests that don't care about the preamble retention block.
func RenderUnderwriterReport(
	ctx context.Context,
	db UnderwriterQueryer,
	customerID, agentID string,
	periodStart, periodEnd time.Time,
	attestation *Attestation,
	retentionWindow map[string]interface{},
	generatedAt time.Time,
) (UnderwriterReport, error) {
	rows, err := RenderRequiredEscalationEvidence(ctx, db, customerID, agentID, periodStart, periodEnd)
	if err != nil {
		return UnderwriterReport{}, err
	}
	metrics, err := RenderAggregatedMetrics(ctx, db, customerID, agentID, periodStart, periodEnd, WindowByAgent)
	if err != nil {
		return UnderwriterReport{}, err
	}

	sysIdent := map[string]interface{}{
		"customer_id":  customerID,
		"agent_id":     agentID,
		"period_start": periodStart.UTC().Format(time.RFC3339),
		"period_end":   periodEnd.UTC().Format(time.RFC3339),
		"event_count":  metrics.TotalActions,
	}
	if retentionWindow != nil {
		sysIdent["retention_window_configured"] = retentionWindow
	}

	return UnderwriterReport{
		Scope:       "agent",
		Format:      FormatUnderwriter,
		CustomerID:  customerID,
		AgentID:     agentID,
		PeriodStart: periodStart.UTC().Format(time.RFC3339),
		PeriodEnd:   periodEnd.UTC().Format(time.RFC3339),
		GeneratedAt: generatedAt.UTC().Format(time.RFC3339),
		Preamble: UnderwriterPreamble{
			Title:                "Underwriter Audit Export — AI Agent Governance Evidence",
			Framing:              "Per-decision governance evidence from an autonomous AI agent system, structured for AI-liability underwriting and insurance broker review. Surfaces required-escalation evidence, aggregated loss-frequency metrics, and tamper-evident chain integrity.",
			FormatVersion:        UnderwriterFormatVersion,
			RegulatoryReferences: underwriterRegulatoryReferences,
			SystemIdentification: sysIdent,
			Attestation:          attestation,
			Disclaimer:           underwriterDisclaimer,
		},
		RequiredEscalation: EscalationSection{
			Summary: summariseEscalations(rows),
			Rows:    rows,
		},
		AggregatedMetrics: metrics,
	}, nil
}

// WriteUnderwriterNDJSON serialises the report as newline-delimited JSON,
// mirroring the §6 SIEM-stream contract (one independently-parseable JSON
// object per line, no enclosing array, no commas between objects). The
// order — preamble, then summary, then aggregated metrics, then one line per
// row — is part of the contract; downstream tools can stream-parse without
// buffering the full report.
//
// Strict NDJSON: every line is one JSON object, terminated with '\n'. No
// trailing comma, no blank lines between objects. Each object carries a
// `kind` discriminator so a consumer can route lines to the right schema.
func WriteUnderwriterNDJSON(w io.Writer, r UnderwriterReport) error {
	enc := json.NewEncoder(w)
	// preamble
	if err := enc.Encode(map[string]interface{}{
		"kind":     "preamble",
		"preamble": r.Preamble,
		"scope":    r.Scope,
		"format":   r.Format,
		// envelope identifiers travel on the preamble line so a consumer
		// that drops mid-stream can still attribute the rows it has.
		"customer_id":  r.CustomerID,
		"agent_id":     r.AgentID,
		"period_start": r.PeriodStart,
		"period_end":   r.PeriodEnd,
		"generated_at": r.GeneratedAt,
	}); err != nil {
		return err
	}
	// section header (escalation summary)
	if err := enc.Encode(map[string]interface{}{
		"kind":    "required_escalation_summary",
		"summary": r.RequiredEscalation.Summary,
	}); err != nil {
		return err
	}
	// one line per escalation row
	for _, row := range r.RequiredEscalation.Rows {
		if err := enc.Encode(map[string]interface{}{
			"kind": "required_escalation_row",
			"row":  row,
		}); err != nil {
			return err
		}
	}
	// aggregated metrics
	if err := enc.Encode(map[string]interface{}{
		"kind":    "aggregated_metrics",
		"metrics": r.AggregatedMetrics,
	}); err != nil {
		return err
	}
	return nil
}

// MarshalUnderwriterJSON serialises the report as a single pretty-printed
// JSON document (UnderwriterReport). The JSON path is the canonical one for
// PDF rendering downstream; NDJSON is the stream-friendly path for SIEM /
// log-shipper consumption (mirrors §6 contract).
func MarshalUnderwriterJSON(r UnderwriterReport) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
