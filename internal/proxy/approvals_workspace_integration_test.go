//go:build integration

// HTTP-level integration test for Feature 10: /api/approvals honors the
// X-Workspace-Kind filter, and stays customer-scoped (cross-tenant negative).
// Reuses setupEnv / seedCustomerWithAgent / mintJWT from the sibling
// integration files in this package.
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
	"time"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/proxy"
	"github.com/onkernel/kernel/internal/token"
)

func approvalsServer(t *testing.T, built *proxy.Built) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/approvals", auth.AuthMiddleware(built.Handler.HandleListApprovals))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func listApprovals(t *testing.T, srv *httptest.Server, jwt, workspaceKind string) (int, []map[string]interface{}) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/api/approvals", nil)
	req.Header.Set("Authorization", "Bearer "+jwt)
	if workspaceKind != "" {
		req.Header.Set("X-Workspace-Kind", workspaceKind)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/approvals: %v", err)
	}
	defer resp.Body.Close()
	var out []map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestApprovals_WorkspaceFilter(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "appr-a", plan.TierSandbox) // gives prod agent appr-a-bot
	e.seedCustomerWithAgent(t, "appr-b", plan.TierSandbox)
	srv := approvalsServer(t, e.built)

	// Register a second agent for A in the SANDBOX workspace (the seeded one is
	// prod). Both workspaces already exist from CreateCustomer.
	sandboxAgent := identity.Agent{
		ID:          "appr-a-sandbot",
		Name:        "Sandbox Bot",
		CustomerID:  "appr-a",
		WorkspaceID: "appr-a-sandbox",
	}
	if err := e.built.AgentStore.Register(sandboxAgent, "appr-a"); err != nil {
		t.Fatalf("register sandbox agent: %v", err)
	}

	scope := token.Scope{Action: "wire_transfer", Amount: 100, Currency: "USD"}
	// One pending approval per workspace (workspace resolved from the agent).
	prodPend := e.built.ApprovalStore.CreatePending("appr-a", "appr-a-bot", "wire_transfer", scope, 48*time.Hour, "chain-prod", nil)
	sandPend := e.built.ApprovalStore.CreatePending("appr-a", "appr-a-sandbot", "wire_transfer", scope, 48*time.Hour, "chain-sand", nil)
	if prodPend == nil || sandPend == nil {
		t.Fatal("CreatePending returned nil")
	}

	jwtA := mintJWT(t, "appr-a")

	// No header → both approvals.
	status, all := listApprovals(t, srv, jwtA, "")
	if status != http.StatusOK {
		t.Fatalf("list (no header): status=%d, want 200", status)
	}
	if len(all) != 2 {
		t.Fatalf("no-header list returned %d, want 2", len(all))
	}
	// Sanity: workspace_id resolved on each row.
	for _, a := range all {
		if a["workspace_id"] == "" || a["workspace_id"] == nil {
			t.Errorf("approval %v missing resolved workspace_id", a["id"])
		}
	}

	// prod filter → only the prod-agent approval.
	status, prodList := listApprovals(t, srv, jwtA, "prod")
	if status != http.StatusOK {
		t.Fatalf("list (prod): status=%d, want 200", status)
	}
	if len(prodList) != 1 || prodList[0]["workspace_id"] != "appr-a-prod" {
		t.Fatalf("prod filter returned %d rows (%+v), want 1 in appr-a-prod", len(prodList), prodList)
	}
	if prodList[0]["agent_id"] != "appr-a-bot" {
		t.Errorf("prod approval agent_id = %v, want appr-a-bot", prodList[0]["agent_id"])
	}

	// sandbox filter → only the sandbox-agent approval.
	_, sandList := listApprovals(t, srv, jwtA, "sandbox")
	if len(sandList) != 1 || sandList[0]["workspace_id"] != "appr-a-sandbox" {
		t.Fatalf("sandbox filter returned %d rows (%+v), want 1 in appr-a-sandbox", len(sandList), sandList)
	}

	// Cross-tenant negative: customer B sees none of A's approvals.
	_, bList := listApprovals(t, srv, mintJWT(t, "appr-b"), "")
	if len(bList) != 0 {
		t.Fatalf("cross-tenant: B saw %d of A's approvals, want 0", len(bList))
	}
}
