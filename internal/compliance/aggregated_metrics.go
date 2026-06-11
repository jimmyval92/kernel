// Aggregated-metrics primitive (Sprint 04 spec §4).
//
// One windowed rollup over audit_events that powers:
//
//   (a) Underwriter format §4 — agent-window rollup (this PR's consumer).
//   (b) Multi-agent Phase 3 — chain-window rollup (same logic, group by
//       chain_id instead of agent_id).
//   (c) Future cost analytics — token/cost columns already exist on
//       audit_events (Sprint 03 added them as nullable); same window logic,
//       different field projection.
//
// The window dimension is exposed via the WindowBy parameter so the same
// query body serves both today's underwriter consumer and Phase 3 without a
// second implementation.
//
// SCHEMA REALITY — read this before changing the WHERE clauses.
// audit_events.verdict is hardcoded '' on INSERT (pg_store.go:169). Verdict
// derives from the event column. The COUNT(*) FILTER (...) clauses below
// use the canonical event-to-verdict mapping from
// kernel-docs/engineering/handoffs/sprint-04-demo-sse-backend-2026-06-11.md:
//
//   ALLOW         ⇔ event IN ('action_executed','token_issued','approved')
//   DENY          ⇔ event IN ('policy_denial','token_denied','rejected',
//                             'blocked','intent_drift','anomaly_detected',
//                             'circuit_trip')
//   REQUIRE_HUMAN ⇔ event = 'escalated'
//   BLOCKED       ⇔ event = 'blocked'  (scanner trip; subset of DENY)
//
// Mirrors pg_store.go:553-666 — the existing KPI aggregation already does
// this mapping; we follow the same shape so future schema changes touch one
// place.

package compliance

import (
	"context"
	"fmt"
	"time"
)

// WindowBy is the grouping dimension for RenderAggregatedMetrics. Exposed
// per spec §4.3 so Phase 3's chain-window rollup reuses this primitive.
type WindowBy string

const (
	// WindowByAgent groups counts under one agent_id over the period. This
	// is the underwriter format §4 consumer.
	WindowByAgent WindowBy = "agent"
	// WindowByChain groups counts under one chain_id over the period. Used
	// by the multi-agent Phase 3 rollup (chain-as-unit-of-analysis).
	WindowByChain WindowBy = "chain"
)

// AggregatedMetrics is the §4.1 struct: one row of windowed counts + rates,
// keyed by either AgentID or ChainID depending on WindowBy.
type AggregatedMetrics struct {
	CustomerID                string    `json:"customer_id"`
	WindowBy                  string    `json:"window_by"`            // "agent"|"chain"
	AgentID                   string    `json:"agent_id,omitempty"`   // populated when WindowByAgent
	ChainID                   string    `json:"chain_id,omitempty"`   // populated when WindowByChain
	PeriodStart               time.Time `json:"period_start"`
	PeriodEnd                 time.Time `json:"period_end"`
	TotalActions              int64     `json:"total_actions"`
	AllowCount                int64     `json:"allow_count"`
	DenyCount                 int64     `json:"deny_count"`
	RequireHumanCount         int64     `json:"require_human_count"`
	BlockedCount              int64     `json:"blocked_count"`
	OverrideCount             int64     `json:"override_count"`
	DenyRate                  float64   `json:"deny_rate"`                       // DenyCount / TotalActions
	RequireHumanRate          float64   `json:"require_human_rate"`              // RequireHumanCount / TotalActions
	MeanTimeToApprovalSec     float64   `json:"mean_time_to_approval_seconds"`   // resolved escalations only
	EscalationsOccurred       int64     `json:"escalations_occurred"`
	EscalationsFailedTTL      int64     `json:"escalations_failed_ttl"`
	EscalationsFailedOverride int64     `json:"escalations_failed_override"`
}

// RenderAggregatedMetrics computes the windowed rollup over audit_events for
// (customerID, key) in [periodStart, periodEnd]. `key` is the agent_id when
// windowBy=agent, the chain_id when windowBy=chain.
//
// Cross-tenant pin: customer_id = $1 is in EVERY subquery / filter. A caller
// who has no customer scope (empty customerID) gets the zero struct, not an
// unbounded scan.
func RenderAggregatedMetrics(
	ctx context.Context,
	db UnderwriterQueryer,
	customerID, key string,
	periodStart, periodEnd time.Time,
	windowBy WindowBy,
) (AggregatedMetrics, error) {
	if customerID == "" {
		return AggregatedMetrics{WindowBy: string(windowBy)}, nil
	}
	if windowBy != WindowByAgent && windowBy != WindowByChain {
		return AggregatedMetrics{}, fmt.Errorf("aggregated metrics: unsupported windowBy %q (expected %q or %q)",
			windowBy, WindowByAgent, WindowByChain)
	}

	keyCol := "agent_id"
	if windowBy == WindowByChain {
		keyCol = "chain_id"
	}

	// Counts query: event-based filters per the handoff doc. NOT verdict-
	// based — verdict is hardcoded '' on INSERT.
	countsQuery := fmt.Sprintf(`
SELECT
  COUNT(*)                                                                   AS total_actions,
  COUNT(*) FILTER (WHERE event IN ('action_executed','token_issued','approved')) AS allow_count,
  COUNT(*) FILTER (WHERE event IN ('policy_denial','token_denied','rejected','blocked','intent_drift','anomaly_detected','circuit_trip')) AS deny_count,
  COUNT(*) FILTER (WHERE event = 'escalated')                                AS require_human_count,
  COUNT(*) FILTER (WHERE event = 'blocked')                                  AS blocked_count,
  COUNT(*) FILTER (WHERE decision_source = 'admin')                          AS override_count
FROM audit_events
WHERE customer_id = $1
  AND %s        = $2
  AND created_at BETWEEN $3 AND $4
`, keyCol)

	var m AggregatedMetrics
	m.CustomerID = customerID
	m.WindowBy = string(windowBy)
	if windowBy == WindowByAgent {
		m.AgentID = key
	} else {
		m.ChainID = key
	}
	m.PeriodStart = periodStart.UTC()
	m.PeriodEnd = periodEnd.UTC()

	// Use QueryContext + a single Next() for the counts row. The renderer's
	// UnderwriterQueryer interface deliberately doesn't expose QueryRow —
	// keeping a one-method surface so the test fake stays minimal.
	countRows, err := db.QueryContext(ctx, countsQuery, customerID, key, periodStart.UTC(), periodEnd.UTC())
	if err != nil {
		return AggregatedMetrics{}, fmt.Errorf("aggregated metrics: counts query: %w", err)
	}
	if !countRows.Next() {
		// COUNT(*) always returns a row, even when no audit rows match.
		// Closed cursor or driver bug → zero struct + close.
		_ = countRows.Close()
		return m, nil
	}
	if err := countRows.Scan(
		&m.TotalActions,
		&m.AllowCount,
		&m.DenyCount,
		&m.RequireHumanCount,
		&m.BlockedCount,
		&m.OverrideCount,
	); err != nil {
		_ = countRows.Close()
		return AggregatedMetrics{}, fmt.Errorf("aggregated metrics: counts scan: %w", err)
	}
	_ = countRows.Close()

	if m.TotalActions > 0 {
		m.DenyRate = float64(m.DenyCount) / float64(m.TotalActions)
		m.RequireHumanRate = float64(m.RequireHumanCount) / float64(m.TotalActions)
	}

	// Escalation outcomes + mean-time-to-approval. Reuses the §3 projection
	// so the count line in §4 always reconciles with the row count in §3.
	rows, err := RenderRequiredEscalationEvidence(ctx, db, customerID, key, periodStart, periodEnd)
	if err != nil && windowBy == WindowByAgent {
		// Chain-window rollup doesn't filter escalations by agent_id, so
		// it's expected to return nothing through this path. Only surface
		// the error on the agent-window path where the result matters.
		return AggregatedMetrics{}, err
	}
	var sumTTAFor float64
	var nTTA int64
	for _, r := range rows {
		switch r.Outcome {
		case "occurred":
			m.EscalationsOccurred++
			if r.ResolvedAt != "" {
				if start, errStart := time.Parse(time.RFC3339, r.EscalationRequiredAt); errStart == nil {
					if end, errEnd := time.Parse(time.RFC3339, r.ResolvedAt); errEnd == nil {
						sumTTAFor += end.Sub(start).Seconds()
						nTTA++
					}
				}
			}
		case "failed_ttl":
			m.EscalationsFailedTTL++
		case "failed_override":
			m.EscalationsFailedOverride++
		}
	}
	if nTTA > 0 {
		m.MeanTimeToApprovalSec = sumTTAFor / float64(nTTA)
	}

	return m, nil
}
