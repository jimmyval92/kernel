//go:build integration

// HTTP-level integration test for compliance export Feature 2 slice 2:
//   GET /api/audit/report?scope=agent&agent_id=<id>&date=<YYYY-MM-DD>
// plus CSV output (?as=csv or Accept: text/csv). Reuses setupEnv /
// seedCustomerWithAgent / mintJWT / reportServer from the sibling integration
// files in this package.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/plan"
)

// rawGet issues an authenticated GET and returns status, Content-Type, and body.
func rawGet(t *testing.T, url, jwt, accept string) (int, string, []byte) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+jwt)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), body
}

func TestComplianceReport_AgentDay(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "report-a2", plan.TierSandbox)
	e.seedCustomerWithAgent(t, "report-b2", plan.TierSandbox)
	srv := reportServer(t, e.built)

	const agentID = "report-a2-bot" // seedCustomerWithAgent registers <cust>-bot
	date := time.Now().UTC().Format("2006-01-02")
	scanRat := governance.ScannerBlock("Stripe Key", "params.body", "")

	must := func(err error) {
		if err != nil {
			t.Fatalf("LogEvent: %v", err)
		}
	}
	// Two events today for the agent: a structured block + a legacy row.
	must(e.built.AuditStore.LogEvent(audit.AuditEntry{
		CustomerID: "report-a2", ChainID: "chain-x", AgentID: agentID,
		Event: audit.EventSecretBlocked, Action: "charge_card", Rationale: &scanRat,
	}))
	must(e.built.AuditStore.LogEvent(audit.AuditEntry{
		CustomerID: "report-a2", ChainID: "chain-y", AgentID: agentID,
		Event: audit.EventActionExecuted, Action: "noop", Result: "executed (legacy)",
	}))

	base := srv.URL + "/api/audit/report?scope=agent&agent_id=" + agentID + "&date=" + date + "&format=general"

	// Owner A, JSON.
	status, ctype, body := rawGet(t, base, mintJWT(t, "report-a2"), "")
	if status != http.StatusOK {
		t.Fatalf("owner agent report: status=%d, want 200 (body=%s)", status, body)
	}
	if !strings.Contains(ctype, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ctype)
	}
	var rep map[string]interface{}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if rep["scope"] != "agent" || rep["agent_id"] != agentID || rep["date"] != date {
		t.Errorf("report header wrong: %+v", rep)
	}
	if ec, _ := rep["event_count"].(float64); int(ec) != 2 {
		t.Fatalf("event_count = %v, want 2", rep["event_count"])
	}
	events, _ := rep["events"].([]interface{})
	var sawControl bool
	for _, raw := range events {
		ev, _ := raw.(map[string]interface{})
		if ev["control_id"] == "GOV-D-02" && ev["layer"] == "scanner" {
			sawControl = true
		}
	}
	if !sawControl {
		t.Error("structured GOV-D-02 event missing from agent-day report")
	}

	// Cross-tenant negative: B cannot report A's agent.
	statusB, _, _ := rawGet(t, base, mintJWT(t, "report-b2"), "")
	if statusB != http.StatusNotFound {
		t.Fatalf("cross-tenant agent report: status=%d, want 404", statusB)
	}

	// CSV via &as=csv.
	statusCSV, ctypeCSV, bodyCSV := rawGet(t, base+"&as=csv", mintJWT(t, "report-a2"), "")
	if statusCSV != http.StatusOK {
		t.Fatalf("CSV report: status=%d, want 200", statusCSV)
	}
	if !strings.Contains(ctypeCSV, "text/csv") {
		t.Errorf("CSV Content-Type = %q, want text/csv", ctypeCSV)
	}
	// The endpoint embeds the attestation as a leading `#`-comment block
	// (slice 4); the event table follows. Assert the block is present, then
	// parse the table with comments skipped.
	if !strings.Contains(string(bodyCSV), "# attestation.chain_intact:") {
		t.Errorf("CSV missing attestation comment block; body=%q", bodyCSV)
	}
	rdr := csv.NewReader(strings.NewReader(string(bodyCSV)))
	rdr.Comment = '#'
	recs, err := rdr.ReadAll()
	if err != nil {
		t.Fatalf("parse CSV (comments skipped): %v", err)
	}
	if len(recs) != 3 { // header + 2 events
		t.Fatalf("CSV table has %d records, want 3 (header + 2 events)", len(recs))
	}
	if recs[0][0] != "timestamp" {
		t.Errorf("CSV header[0] = %q, want timestamp", recs[0][0])
	}

	// CSV via Accept header (no as= param).
	statusAcc, ctypeAcc, _ := rawGet(t, base, mintJWT(t, "report-a2"), "text/csv")
	if statusAcc != http.StatusOK || !strings.Contains(ctypeAcc, "text/csv") {
		t.Errorf("Accept: text/csv → status=%d ctype=%q, want 200 text/csv", statusAcc, ctypeAcc)
	}

	// Validation: missing date and bad date → 400; missing agent_id → 400.
	if s, _, _ := rawGet(t, srv.URL+"/api/audit/report?scope=agent&agent_id="+agentID+"&format=general", mintJWT(t, "report-a2"), ""); s != http.StatusBadRequest {
		t.Errorf("missing date: status=%d, want 400", s)
	}
	if s, _, _ := rawGet(t, srv.URL+"/api/audit/report?scope=agent&agent_id="+agentID+"&date=2026-13-99&format=general", mintJWT(t, "report-a2"), ""); s != http.StatusBadRequest {
		t.Errorf("bad date: status=%d, want 400", s)
	}
	if s, _, _ := rawGet(t, srv.URL+"/api/audit/report?scope=agent&date="+date+"&format=general", mintJWT(t, "report-a2"), ""); s != http.StatusBadRequest {
		t.Errorf("missing agent_id: status=%d, want 400", s)
	}
}
