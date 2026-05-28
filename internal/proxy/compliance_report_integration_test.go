//go:build integration

// HTTP-level integration test for the compliance export (Feature 2 slice 1):
//   GET /api/audit/report?scope=task&id=<chain_id>&format=general
// Seeds a chain of audit rows (structured + manual + legacy) and asserts the
// general-format report renders them, plus a cross-tenant negative (customer B
// cannot report customer A's chain).
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/proxy"
)

func reportServer(t *testing.T, built *proxy.Built) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/audit/report", auth.AuthMiddleware(built.Handler.HandleAuditReport))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func getReport(t *testing.T, srv *httptest.Server, jwt, scope, id, format string) (int, map[string]interface{}) {
	t.Helper()
	url := srv.URL + "/api/audit/report?scope=" + scope + "&id=" + id + "&format=" + format
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+jwt)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET report: %v", err)
	}
	defer resp.Body.Close()
	var body map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func TestComplianceReport_TaskGeneral(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "report-a", plan.TierSandbox)
	e.seedCustomerWithAgent(t, "report-b", plan.TierSandbox)
	srv := reportServer(t, e.built)

	const chainID = "task-chain-1"
	scanRat := governance.ScannerBlock("Stripe Key", "params.body", "")
	allowRat := governance.Allowed()

	// Seed a 3-event chain for customer A: a scanner block (structured), a
	// manual approval (approver provenance), and a legacy row (no rationale).
	must := func(err error) {
		if err != nil {
			t.Fatalf("LogEvent: %v", err)
		}
	}
	must(e.built.AuditStore.LogEvent(audit.AuditEntry{
		CustomerID: "report-a", ChainID: chainID, AgentID: "report-a-bot",
		Event: audit.EventSecretBlocked, Action: "charge_card", Rationale: &scanRat,
	}))
	must(e.built.AuditStore.LogEvent(audit.AuditEntry{
		CustomerID: "report-a", ChainID: chainID, AgentID: "report-a-bot",
		Event: audit.EventApproved, Action: "wire_transfer",
		DecisionSource: "manual", Approver: "ciso@report-a.com", Rationale: &allowRat,
	}))
	must(e.built.AuditStore.LogEvent(audit.AuditEntry{
		CustomerID: "report-a", ChainID: chainID, AgentID: "report-a-bot",
		Event: audit.EventActionExecuted, Action: "noop",
		Result: "executed (legacy, no rationale)",
	}))

	// Owner A gets the full report.
	status, body := getReport(t, srv, mintJWT(t, "report-a"), "task", chainID, "general")
	if status != http.StatusOK {
		t.Fatalf("owner report: status=%d, want 200 (body=%+v)", status, body)
	}
	if body["scope"] != "task" || body["id"] != chainID || body["format"] != "general" {
		t.Errorf("report header wrong: %+v", body)
	}
	if body["customer_id"] != "report-a" {
		t.Errorf("customer_id = %v, want report-a", body["customer_id"])
	}
	if ec, _ := body["event_count"].(float64); int(ec) != 3 {
		t.Fatalf("event_count = %v, want 3", body["event_count"])
	}
	events, ok := body["events"].([]interface{})
	if !ok || len(events) != 3 {
		t.Fatalf("events not a 3-element array: %+v", body["events"])
	}

	// Scan the events for the three expected shapes (order is created_at ASC
	// but rows can share a second, so assert by membership not index).
	var sawControl, sawApprover, sawLegacy bool
	for _, raw := range events {
		ev, _ := raw.(map[string]interface{})
		if ev["control_id"] == "GOV-D-02" && ev["layer"] == "scanner" && ev["verdict"] == "BLOCKED" {
			sawControl = true
		}
		if ev["approver"] == "ciso@report-a.com" && ev["decision_source"] == "manual" {
			sawApprover = true
		}
		if ev["legacy"] == true && ev["control_id"] == nil {
			if note, _ := ev["note"].(string); note != "" {
				sawLegacy = true
			}
		}
	}
	if !sawControl {
		t.Error("did not find the structured GOV-D-02 scanner-block event")
	}
	if !sawApprover {
		t.Error("did not find the manual approval with approver identity")
	}
	if !sawLegacy {
		t.Error("did not find the legacy fallback event with a note")
	}

	// Cross-tenant negative: customer B must not be able to report A's chain.
	statusB, bodyB := getReport(t, srv, mintJWT(t, "report-b"), "task", chainID, "general")
	if statusB != http.StatusNotFound {
		t.Fatalf("cross-tenant report: status=%d, want 404 (body=%+v)", statusB, bodyB)
	}

	// Input validation: missing id → 400; unsupported format → 400.
	if s, _ := getReport(t, srv, mintJWT(t, "report-a"), "task", "", "general"); s != http.StatusBadRequest {
		t.Errorf("missing id: status=%d, want 400", s)
	}
	if s, _ := getReport(t, srv, mintJWT(t, "report-a"), "task", chainID, "eu_ai_act"); s != http.StatusBadRequest {
		t.Errorf("unsupported format: status=%d, want 400", s)
	}
}
