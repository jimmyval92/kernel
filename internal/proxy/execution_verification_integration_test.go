//go:build integration

// End-to-end execution verification (GOV-V-01) — the demo proof.
// Drives the real two-phase flow over HTTP: /v1/agent-action (ALLOW → decision_id
// + token + stored approved fingerprint) → /v1/execute with mutated
// executed_params → Kernel reconciles and appends a signed execution_reconciled
// row, and the chain stays intact.
//
//	Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//	          go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/onkernel/kernel/internal/plan"
)

func postExecute(t *testing.T, e *envTest, agentID, tokenID, customerID, decisionID string, body map[string]interface{}) int {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, e.proxySrv.URL+"/v1/execute", bytes.NewReader(raw))
	req.Header.Set("X-Agent-ID", agentID)
	req.Header.Set("X-Token-ID", tokenID)
	req.Header.Set("X-Customer-ID", customerID)
	if decisionID != "" {
		req.Header.Set("X-Kernel-Decision-Id", decisionID)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/execute: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// The headline demo: Kernel catches a param_drift at the egress, links the
// reconciliation to its decision, and keeps the chain intact.
func TestExecutionVerification_CatchesParamDriftEndToEnd(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	// Enterprise → the feature gate is auto-on (bundled).
	apiKey := e.seedCustomerWithAgent(t, "ev-paramdrift", plan.TierEnterprise)

	// 1. Approve: agent declares amount 1000 to bank-A.
	approved := map[string]interface{}{"amount": 1000.0, "currency": "GBP", "counterparty": "bank-A"}
	status, _, body := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", approved)
	if status >= 400 {
		t.Fatalf("agent-action status=%d body=%+v", status, body)
	}
	decisionID, _ := body["decision_id"].(string)
	tokenID, _ := body["token_id"].(string)
	if decisionID == "" || tokenID == "" {
		t.Fatalf("missing decision_id/token_id in ALLOW response: %+v", body)
	}

	// 2. Execute: the agent actually moves 1500 (amount mutated post-approval).
	execStatus := postExecute(t, e, "ev-paramdrift-bot", tokenID, "ev-paramdrift", decisionID, map[string]interface{}{
		"executed_params": map[string]interface{}{"amount": 1500.0, "currency": "GBP", "counterparty": "bank-A"},
	})
	if execStatus >= 400 {
		t.Fatalf("/v1/execute status=%d", execStatus)
	}

	// 3. A signed execution_reconciled row exists, classified param_drift, linked
	// to the decision.
	var result, parent sql.NullString
	err := e.db.QueryRow(`
		SELECT result_json->>'result', parent_audit_id
		FROM audit_events
		WHERE event = 'execution_reconciled' AND customer_id = $1
		ORDER BY created_at DESC LIMIT 1`, "ev-paramdrift").Scan(&result, &parent)
	if err != nil {
		t.Fatalf("no execution_reconciled row found: %v", err)
	}
	if result.String != "param_drift" {
		t.Fatalf("reconciliation result = %q, want param_drift", result.String)
	}
	if parent.String != decisionID {
		t.Fatalf("parent_audit_id = %q, want decision_id %q", parent.String, decisionID)
	}

	// 4. The chain (decision + reconciliation rows) is intact.
	bad, err := e.built.AuditStore.VerifyChain("ev-paramdrift")
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if bad != -1 {
		t.Fatalf("chain broken at seq %d after reconciliation row landed", bad)
	}

	// 5. Read-path contract: the audit API exposes parent_audit_id, so the
	// dashboard can attach the reconciliation row to its decision. Regression
	// guard for the read-path gap (the SELECTs didn't carry parent_audit_id).
	entries, err := e.built.AuditStore.List("ev-paramdrift")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var sawReconciled bool
	for _, en := range entries {
		if en.Event == "execution_reconciled" {
			sawReconciled = true
			if en.ParentAuditID != decisionID {
				t.Fatalf("read path: execution_reconciled ParentAuditID=%q, want decision_id %q (dashboard links on this)", en.ParentAuditID, decisionID)
			}
		}
	}
	if !sawReconciled {
		t.Fatal("read path: List returned no execution_reconciled entry")
	}
}

// Sandbox is never allowed the feature: an execute with executed_params runs the
// legacy path — NO execution_reconciled row is emitted (gate silent).
func TestExecutionVerification_SandboxGateSilent(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "ev-sandbox", plan.TierSandbox)

	approved := map[string]interface{}{"amount": 1000.0, "currency": "GBP", "counterparty": "bank-A"}
	status, _, body := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", approved)
	if status >= 400 {
		t.Fatalf("agent-action status=%d", status)
	}
	tokenID, _ := body["token_id"].(string)
	decisionID, _ := body["decision_id"].(string)

	_ = postExecute(t, e, "ev-sandbox-bot", tokenID, "ev-sandbox", decisionID, map[string]interface{}{
		"executed_params": map[string]interface{}{"amount": 1500.0, "currency": "GBP", "counterparty": "bank-A"},
	})

	var n int
	if err := e.db.QueryRow(
		`SELECT COUNT(*) FROM audit_events WHERE event='execution_reconciled' AND customer_id=$1`, "ev-sandbox",
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("Sandbox emitted %d execution_reconciled rows, want 0 (gate must be silent)", n)
	}
}
