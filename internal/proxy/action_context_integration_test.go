//go:build integration

// HTTP-level integration test for Feature 3 (ADR-0004): the per-action context
// is captured on the agent-action path and round-trips through the
// audit_events.context column — with the IBAN redacted. Reuses setupEnv /
// seedCustomerWithAgent / postAgentAction from the sibling integration files.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/onkernel/kernel/internal/plan"
)

func TestActionContext_WireTransferRoundTrips(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "ctx-a", plan.TierSandbox)

	// IBAN-shaped but with no 13+ contiguous digit run, so the Layer-1 scanner
	// (credit-card matcher) doesn't pre-empt the executed path we're testing.
	// BuildContext redacts it regardless; the unit suite covers a real IBAN.
	const rawIBAN = "GB29NWBKXY12ZW34QP56MN78"

	// playground intent permits wire_transfer with the "mock" target; the
	// always-allow seeded policy approves it. "mock" isn't a registered target
	// in the harness, so it takes the "no webhook configured, executed" branch
	// — which still logs EventActionExecuted with the captured context.
	status, _, body := e.postAgentAction(t, apiKey, "playground", "wire_transfer", "mock", map[string]interface{}{
		"amount":           5000.0,
		"currency":         "USD",
		"beneficiary_name": "Demo Vendor",
		"beneficiary_iban": rawIBAN,
		"reference":        "invoice 42",
	})
	if status >= 400 {
		t.Fatalf("wire_transfer: status=%d, want executed (<400); body=%+v", status, body)
	}
	if body["status"] != "executed" {
		t.Fatalf("status field = %v, want executed; body=%+v", body["status"], body)
	}

	// Read the context column straight from the executed audit row.
	var ctxJSON []byte
	err := e.db.QueryRow(
		`SELECT context FROM audit_events
		 WHERE customer_id = $1 AND event = 'action_executed'
		 ORDER BY created_at DESC LIMIT 1`, "ctx-a",
	).Scan(&ctxJSON)
	if err != nil {
		t.Fatalf("read context column: %v", err)
	}
	if len(ctxJSON) == 0 || string(ctxJSON) == "null" {
		t.Fatal("context column is NULL — context was not persisted")
	}

	// The raw IBAN must never appear in the stored context.
	if strings.Contains(string(ctxJSON), rawIBAN) {
		t.Fatalf("raw IBAN leaked into persisted context: %s", ctxJSON)
	}

	var ctx struct {
		Action string                 `json:"action"`
		Fields map[string]interface{} `json:"fields"`
	}
	if err := json.Unmarshal(ctxJSON, &ctx); err != nil {
		t.Fatalf("unmarshal context: %v", err)
	}
	if ctx.Action != "wire_transfer" {
		t.Errorf("context.action = %q, want wire_transfer", ctx.Action)
	}
	if ctx.Fields["beneficiary_name"] != "Demo Vendor" {
		t.Errorf("beneficiary_name = %v, want Demo Vendor", ctx.Fields["beneficiary_name"])
	}
	if ctx.Fields["amount"] != 5000.0 {
		t.Errorf("amount = %v, want 5000", ctx.Fields["amount"])
	}
	iban, _ := ctx.Fields["beneficiary_iban"].(string)
	if iban == "" || strings.Contains(iban, rawIBAN) {
		t.Errorf("beneficiary_iban not redacted: %q", iban)
	}
	if !strings.Contains(iban, "IBAN") {
		t.Errorf("redacted IBAN should be self-labelling, got %q", iban)
	}
}
