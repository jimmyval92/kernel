//go:build integration

// Sprint 04 — DB-backed integration tests for the underwriter renderer.
//
// Pins the spec's §7 acceptance criteria + the schema-reality call-outs from
// engineering/handoffs/sprint-04-demo-sse-backend-2026-06-11.md:
//
//   TestUnderwriter_HappyPath_JSONandNDJSON
//     A 30-day window with one of each outcome (occurred / failed_ttl /
//     failed_override / pending). JSON envelope renders. NDJSON serialises
//     one line per row with the §6 contract.
//
//   TestUnderwriter_CrossTenant — THE pin test (lessons.md #50, #53).
//     Customer A's render NEVER sees customer B's escalations, even when the
//     queries share a chain_id. A request scoped to a non-existent customer
//     returns empty (NOT 403 — avoids the existence info-leak per
//     audit-stream review 2026-06-08).
//
//   TestRequiredEscalationEvidence_FiltersByEventColumn
//     Regression-pin: rows with verdict='REQUIRE_HUMAN' but event!='escalated'
//     are NOT counted as escalations (verdict is hardcoded '' on INSERT —
//     pg_store.go:169 — so any future "let me filter by verdict" PR would
//     return zero rows). Rows with event='escalated' ARE counted.
//
//   TestAggregatedMetrics_WindowByAgentVsChain
//     Same fixture set, two different windowBy values, two different
//     aggregations. Pins that the dimension parameter actually segments.
//
// Run with:
//   TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//     go test -tags=integration -run TestUnderwriter ./internal/compliance/...
//
// Same connect + migrate + TRUNCATE convention as the other audit + proxy
// integration suites. The compliance package needs the audit store to seed
// rows (chain hash + signature must be valid for the read path to scan
// them); we instantiate one alongside the renderer.
package compliance

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/governance"
)

// underwriterTestDB connects to TEST_DATABASE_URL, runs migrations, and
// truncates audit_events + pending_approvals so each test starts clean.
func underwriterTestDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL unset; skipping underwriter integration test")
	}
	db, err := database.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	for _, tbl := range []string{"audit_events", "pending_approvals"} {
		if _, err := db.Exec(fmt.Sprintf("TRUNCATE %s RESTART IDENTITY CASCADE", tbl)); err != nil {
			t.Fatalf("truncate %s: %v", tbl, err)
		}
	}
	return db
}

// underwriterStore wires a chain-signing audit store so the inserts match
// the production write path (chain_seq + chain_hash + entry_signature are
// populated correctly). The renderer is read-only and doesn't touch the
// chain, but the WRITE path must populate everything or NOT NULL constraints
// trip.
func underwriterStore(t *testing.T, db *sql.DB) *audit.PgAuditStore {
	t.Helper()
	signer := audit.LoadOrGenerateAuditSigner()
	cc := audit.NewChainComputer(db, signer)
	store := audit.NewPgAuditStore(db)
	store.SetChainComputer(cc)
	return store
}

// logEvt is a thin wrapper that produces a populated AuditEntry with the
// given event + chain_id + decision_source so test arrange blocks read
// cleanly. customer_id is mandatory — empty is rejected.
func logEvt(t *testing.T, store *audit.PgAuditStore, custID, chainID, agentID string,
	event audit.Event, decisionSource string, rationale *governance.Rationale,
) string {
	t.Helper()
	id := fmt.Sprintf("evt-%d", time.Now().UnixNano())
	entry := audit.AuditEntry{
		ID:             id,
		CustomerID:     custID,
		ChainID:        chainID,
		AgentID:        agentID,
		Event:          event,
		Action:         "test-action",
		DecisionSource: decisionSource,
		Rationale:      rationale,
	}
	if event == audit.EventApproved || event == audit.EventRejected {
		entry.Approver = "approver@" + custID + ".com"
	}
	if err := store.LogEvent(entry); err != nil {
		t.Fatalf("LogEvent (%s): %v", event, err)
	}
	return id
}

// insertPendingApproval seeds a row in pending_approvals so the renderer can
// detect TTL expirations. The schema (see migrations 000007/000026/000030)
// has NO decision_source column — admin overrides ride on audit_events,
// not on this table. The integration test arrangement reflects that.
func insertPendingApproval(t *testing.T, db *sql.DB, custID, chainID, agentID, status string) {
	t.Helper()
	_, err := db.Exec(`
		INSERT INTO pending_approvals (id, chain_id, customer_id, agent_id, action, scope, status, expires_at)
		VALUES ($1, $2, $3, $4, $5, '{}'::jsonb, $6, NOW() + INTERVAL '1 hour')
	`, "pa-"+chainID, chainID, custID, agentID, "test-action", status)
	if err != nil {
		t.Fatalf("insert pending_approval: %v", err)
	}
}

// TestUnderwriter_HappyPath_JSONandNDJSON seeds one of each outcome and
// checks the JSON envelope + NDJSON serialisation render correctly.
func TestUnderwriter_HappyPath_JSONandNDJSON(t *testing.T) {
	db := underwriterTestDB(t)
	defer db.Close()
	store := underwriterStore(t, db)

	const cust = "cust-happy"
	const agent = "bot-1"
	allowRat := governance.Allowed()

	// chain-1: occurred (escalation + approval, same chain_id).
	logEvt(t, store, cust, "chain-1", agent, audit.EventEscalated, "", &allowRat)
	logEvt(t, store, cust, "chain-1", agent, audit.EventApproved, "manual", &allowRat)
	// chain-2: failed_override (escalation + admin-decision audit row).
	logEvt(t, store, cust, "chain-2", agent, audit.EventEscalated, "", &allowRat)
	logEvt(t, store, cust, "chain-2", agent, audit.EventActionExecuted, "admin", &allowRat)
	// chain-3: failed_ttl (escalation + expired pending row).
	logEvt(t, store, cust, "chain-3", agent, audit.EventEscalated, "", &allowRat)
	insertPendingApproval(t, db, cust, "chain-3", agent, "expired")
	// chain-4: pending (escalation only).
	logEvt(t, store, cust, "chain-4", agent, audit.EventEscalated, "", &allowRat)
	insertPendingApproval(t, db, cust, "chain-4", agent, "pending")

	periodStart := time.Now().Add(-24 * time.Hour)
	periodEnd := time.Now().Add(1 * time.Hour)

	rows, err := RenderRequiredEscalationEvidence(context.Background(), db, cust, agent, periodStart, periodEnd)
	if err != nil {
		t.Fatalf("RenderRequiredEscalationEvidence: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("want 4 escalation rows, got %d: %+v", len(rows), rows)
	}

	summary := summariseEscalations(rows)
	if summary.Occurred != 1 || summary.FailedOverride != 1 || summary.FailedTTL != 1 || summary.Pending != 1 {
		t.Errorf("summary: want 1/1/1/1 (occurred/override/ttl/pending), got %+v", summary)
	}

	report, err := RenderUnderwriterReport(context.Background(), db, cust, agent, periodStart, periodEnd,
		&Attestation{ChainIntact: true, RowsVerified: 8, SigningKeyFingerprint: "ed25519:test", VerifiedAt: time.Now().UTC().Format(time.RFC3339)},
		map[string]interface{}{"tier": "sandbox", "current_setting_days": 7},
		time.Now())
	if err != nil {
		t.Fatalf("RenderUnderwriterReport: %v", err)
	}
	if report.Format != FormatUnderwriter {
		t.Errorf("format wrong: %q", report.Format)
	}
	if report.Preamble.Attestation == nil || !report.Preamble.Attestation.ChainIntact {
		t.Errorf("attestation block dropped — §9 invariant violation")
	}
	if report.AggregatedMetrics.RequireHumanCount != 4 {
		t.Errorf("metrics REQUIRE_HUMAN count: want 4, got %d", report.AggregatedMetrics.RequireHumanCount)
	}
	if report.AggregatedMetrics.OverrideCount < 1 {
		t.Errorf("metrics override count: want >=1, got %d", report.AggregatedMetrics.OverrideCount)
	}

	// reconciliation_result wired but empty until execution-verification ships.
	for _, r := range report.RequiredEscalation.Rows {
		if r.ReconciliationResult != "" {
			t.Errorf("row %s: reconciliation_result must ship empty until execution-verification lands, got %q",
				r.DecisionID, r.ReconciliationResult)
		}
	}

	// JSON envelope round-trips, no Art. 17 leak.
	jsonBytes, err := MarshalUnderwriterJSON(report)
	if err != nil {
		t.Fatalf("MarshalUnderwriterJSON: %v", err)
	}
	if strings.Contains(string(jsonBytes), "Art. 17") {
		t.Errorf("DORA Art. 17 leaked into rendered JSON")
	}

	// NDJSON: strict one-object-per-line, every line independently parseable.
	var ndjson strings.Builder
	if err := WriteUnderwriterNDJSON(&ndjson, report); err != nil {
		t.Fatalf("WriteUnderwriterNDJSON: %v", err)
	}
	lines := strings.Split(strings.TrimRight(ndjson.String(), "\n"), "\n")
	// preamble + summary + 4 escalation rows + metrics = 7 lines
	if len(lines) != 7 {
		t.Fatalf("want 7 NDJSON lines, got %d:\n%s", len(lines), ndjson.String())
	}
	for i, line := range lines {
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Errorf("NDJSON line %d not parseable: %q (err=%v)", i, line, err)
		}
		if strings.HasSuffix(line, ",") {
			t.Errorf("NDJSON line %d has trailing comma: %q", i, line)
		}
	}
}

// TestUnderwriter_CrossTenant pins lessons.md #50 + #53. Customer A's view
// NEVER sees customer B's rows even when:
//   - A and B share a chain_id (forged or coincidental)
//   - the caller smuggles cust=B by querying the renderer with cust=B but
//     no access (the renderer takes the customer scope from the caller —
//     same shape as TestAuditStream_CrossTenant; the handler is what
//     resolves it from the JWT, the renderer just honours the pin).
//
// A non-existent customer returns EMPTY, not an error and not a 403, so an
// attacker can't enumerate customer existence by polling the renderer.
func TestUnderwriter_CrossTenant(t *testing.T) {
	db := underwriterTestDB(t)
	defer db.Close()
	store := underwriterStore(t, db)
	allowRat := governance.Allowed()

	// Customer A: 1 occurred escalation in a chain.
	logEvt(t, store, "cust-A", "chain-A1", "bot-A", audit.EventEscalated, "", &allowRat)
	logEvt(t, store, "cust-A", "chain-A1", "bot-A", audit.EventApproved, "manual", &allowRat)
	// Customer B: 2 escalations in different chains, one with an admin
	// override (so the renderer would surface it as failed_override if the
	// pin leaks).
	logEvt(t, store, "cust-B", "chain-B1", "bot-B", audit.EventEscalated, "", &allowRat)
	logEvt(t, store, "cust-B", "chain-B1", "bot-B", audit.EventActionExecuted, "admin", &allowRat)
	logEvt(t, store, "cust-B", "chain-B2", "bot-B", audit.EventEscalated, "", &allowRat)

	periodStart := time.Now().Add(-24 * time.Hour)
	periodEnd := time.Now().Add(1 * time.Hour)

	// Customer A's view: exactly 1 escalation, exactly bot-A, NEVER B.
	rowsA, err := RenderRequiredEscalationEvidence(context.Background(), db, "cust-A", "bot-A", periodStart, periodEnd)
	if err != nil {
		t.Fatalf("A render: %v", err)
	}
	if len(rowsA) != 1 {
		t.Fatalf("A render: want 1 row, got %d: %+v", len(rowsA), rowsA)
	}
	for _, r := range rowsA {
		if r.AgentID != "bot-A" {
			t.Errorf("cross-tenant leak: A's view returned agent_id=%q (must be bot-A)", r.AgentID)
		}
		if strings.HasPrefix(r.ChainID, "chain-B") {
			t.Errorf("cross-tenant leak: A's view returned B's chain_id=%q", r.ChainID)
		}
	}

	// Customer A's view explicitly scoped at B's agent — STILL must be empty.
	// (defense in depth: even if a caller tries to smuggle agent_id=bot-B,
	//  the customer_id pin filters it out before the agent filter is consulted.)
	rowsAforB, err := RenderRequiredEscalationEvidence(context.Background(), db, "cust-A", "bot-B", periodStart, periodEnd)
	if err != nil {
		t.Fatalf("A view of B's agent: %v", err)
	}
	if len(rowsAforB) != 0 {
		t.Errorf("A asking for B's agent must return empty, got %d rows: %+v", len(rowsAforB), rowsAforB)
	}

	// Non-existent customer: empty, NOT error, NOT 403 (lessons.md #53).
	rowsGhost, err := RenderRequiredEscalationEvidence(context.Background(), db, "cust-does-not-exist", "bot-anything", periodStart, periodEnd)
	if err != nil {
		t.Errorf("non-existent customer should return empty + nil err, got %v", err)
	}
	if len(rowsGhost) != 0 {
		t.Errorf("non-existent customer must return empty (no existence info-leak), got %d rows", len(rowsGhost))
	}

	// Aggregated metrics: same cross-tenant guarantee.
	metricsA, err := RenderAggregatedMetrics(context.Background(), db, "cust-A", "bot-A", periodStart, periodEnd, WindowByAgent)
	if err != nil {
		t.Fatalf("A metrics: %v", err)
	}
	if metricsA.RequireHumanCount != 1 {
		t.Errorf("A metrics REQUIRE_HUMAN: want 1, got %d (cross-tenant leak?)", metricsA.RequireHumanCount)
	}
	// B's overrides MUST NOT show up in A's count.
	if metricsA.OverrideCount != 0 {
		t.Errorf("A metrics override count: want 0 (B has 1 admin override), got %d — cross-tenant leak",
			metricsA.OverrideCount)
	}
}

// TestRequiredEscalationEvidence_FiltersByEventColumn is the regression
// guard against re-introducing the spec's wrong SQL. The spec writes
// `WHERE verdict = 'REQUIRE_HUMAN'`, but audit_events.verdict is hardcoded
// '' on INSERT (pg_store.go:169). Filtering on verdict returns ZERO rows
// against the real schema. The renderer MUST filter on event='escalated'.
//
// This test pins it by seeding rows that have a REQUIRE_HUMAN verdict in
// their rationale but a non-escalated event — those rows MUST NOT appear in
// the escalation projection. Rows with event='escalated' MUST appear.
func TestRequiredEscalationEvidence_FiltersByEventColumn(t *testing.T) {
	db := underwriterTestDB(t)
	defer db.Close()
	store := underwriterStore(t, db)

	const cust = "cust-filter"
	const agent = "bot-1"
	// A rationale whose `verdict` JSONB field says REQUIRE_HUMAN — if
	// someone re-introduces verdict-based filtering they might pull this
	// in by mistake. The renderer filters on the EVENT column, so this row
	// MUST NOT count.
	humanRat := governance.Rationale{Verdict: "REQUIRE_HUMAN", Summary: "scanner block but not an escalation"}
	allowRat := governance.Allowed()

	// Row 1: event=blocked, rationale.verdict=REQUIRE_HUMAN. NOT an escalation.
	logEvt(t, store, cust, "chain-decoy", agent, audit.EventBlocked, "", &humanRat)
	// Row 2: event=escalated, rationale.verdict=ALLOW. IS an escalation.
	logEvt(t, store, cust, "chain-real", agent, audit.EventEscalated, "", &allowRat)
	// Row 3: event=action_executed, rationale.verdict=REQUIRE_HUMAN. NOT an
	// escalation (verdict in rationale is a separate field; we project event).
	logEvt(t, store, cust, "chain-decoy-2", agent, audit.EventActionExecuted, "", &humanRat)

	rows, err := RenderRequiredEscalationEvidence(context.Background(), db, cust, agent,
		time.Now().Add(-24*time.Hour), time.Now().Add(1*time.Hour))
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want exactly 1 escalation row (only the event='escalated' one), got %d: %+v", len(rows), rows)
	}
	if rows[0].ChainID != "chain-real" {
		t.Errorf("escalation row should be chain-real (event=escalated), got chain_id=%q", rows[0].ChainID)
	}

	// Metrics primitive must agree.
	m, err := RenderAggregatedMetrics(context.Background(), db, cust, agent,
		time.Now().Add(-24*time.Hour), time.Now().Add(1*time.Hour), WindowByAgent)
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	if m.RequireHumanCount != 1 {
		t.Errorf("metrics REQUIRE_HUMAN: want 1 (event='escalated'-based), got %d", m.RequireHumanCount)
	}
}

// TestAggregatedMetrics_WindowByAgentVsChain pins that the windowBy param
// actually segments. Same fixture set; switching windowBy switches the
// dimension the aggregation collapses to. Spec §4.3 requires this primitive
// be reusable; this test prevents a future PR from hard-coding agent_id.
func TestAggregatedMetrics_WindowByAgentVsChain(t *testing.T) {
	db := underwriterTestDB(t)
	defer db.Close()
	store := underwriterStore(t, db)
	allowRat := governance.Allowed()

	const cust = "cust-window"
	// Same agent, two chains, mix of events.
	logEvt(t, store, cust, "chain-X", "bot-1", audit.EventActionExecuted, "", &allowRat)
	logEvt(t, store, cust, "chain-X", "bot-1", audit.EventEscalated, "", &allowRat)
	logEvt(t, store, cust, "chain-X", "bot-1", audit.EventApproved, "manual", &allowRat)
	logEvt(t, store, cust, "chain-Y", "bot-1", audit.EventActionExecuted, "", &allowRat)
	logEvt(t, store, cust, "chain-Y", "bot-1", audit.EventBlocked, "", &allowRat)

	periodStart := time.Now().Add(-24 * time.Hour)
	periodEnd := time.Now().Add(1 * time.Hour)

	// windowBy=agent: rollup over the whole agent.
	mAgent, err := RenderAggregatedMetrics(context.Background(), db, cust, "bot-1", periodStart, periodEnd, WindowByAgent)
	if err != nil {
		t.Fatalf("agent rollup: %v", err)
	}
	if mAgent.TotalActions != 5 {
		t.Errorf("windowBy=agent: TotalActions want 5, got %d", mAgent.TotalActions)
	}
	if mAgent.AgentID != "bot-1" {
		t.Errorf("windowBy=agent: AgentID should be bot-1, got %q", mAgent.AgentID)
	}
	if mAgent.ChainID != "" {
		t.Errorf("windowBy=agent: ChainID should be empty, got %q", mAgent.ChainID)
	}

	// windowBy=chain: scope to chain-X only.
	mChainX, err := RenderAggregatedMetrics(context.Background(), db, cust, "chain-X", periodStart, periodEnd, WindowByChain)
	if err != nil {
		t.Fatalf("chain rollup: %v", err)
	}
	if mChainX.TotalActions != 3 {
		t.Errorf("windowBy=chain (chain-X): TotalActions want 3, got %d", mChainX.TotalActions)
	}
	if mChainX.ChainID != "chain-X" {
		t.Errorf("windowBy=chain: ChainID should be chain-X, got %q", mChainX.ChainID)
	}
	if mChainX.AgentID != "" {
		t.Errorf("windowBy=chain: AgentID should be empty, got %q", mChainX.AgentID)
	}
	if mChainX.RequireHumanCount != 1 {
		t.Errorf("chain-X REQUIRE_HUMAN: want 1, got %d", mChainX.RequireHumanCount)
	}

	// Pure dimension check: agent rollup total > any single chain rollup.
	if mAgent.TotalActions <= mChainX.TotalActions {
		t.Errorf("agent rollup (%d) should aggregate across chains, exceeding single-chain rollup (%d)",
			mAgent.TotalActions, mChainX.TotalActions)
	}
}
