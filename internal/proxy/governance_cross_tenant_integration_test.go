//go:build integration

// HTTP-level integration test for the cross-tenant governance authz fix:
// Customer B must not be able to PUT /api/agents/{A-agent}/governance —
// it gets 404 and A's policy is left untouched. Same-customer updates still
// work. Reuses setupEnv / seedCustomerWithAgent / mintJWT from sibling files.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/proxy"
)

func governanceServer(t *testing.T, built *proxy.Built) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	// Mirror main.go's /api/agents/ dispatcher for the /governance suffix.
	mux.HandleFunc("/api/agents/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/governance") {
			built.Handler.HandleUpdateGovernance(w, r)
			return
		}
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func putGovernance(t *testing.T, srv *httptest.Server, jwt, agentID, guardrailID, controlID string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"guardrail_id": guardrailID, "control_id": controlID})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, srv.URL+"/api/agents/"+agentID+"/governance", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT governance: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestGovernance_CrossTenantUpdateBlocked(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "gov-a", plan.TierSandbox) // agent gov-a-bot, policy gov-a-policy
	e.seedCustomerWithAgent(t, "gov-b", plan.TierSandbox)
	srv := governanceServer(t, e.built)

	const policyID = "gov-a-policy"
	const aAgent = "gov-a-bot"

	before, err := e.built.PolicyStore.GetPolicy(policyID)
	if err != nil {
		t.Fatalf("read A's policy before: %v", err)
	}

	// Customer B attacks A's agent governance — must 404 (no existence leak).
	if status := putGovernance(t, srv, mintJWT(t, "gov-b"), aAgent, "", ""); status != http.StatusNotFound {
		t.Fatalf("cross-tenant governance update: status=%d, want 404", status)
	}

	// A's policy must be byte-for-byte unchanged (no scanner disable, no owner
	// reassignment).
	after, err := e.built.PolicyStore.GetPolicy(policyID)
	if err != nil {
		t.Fatalf("read A's policy after: %v", err)
	}
	if after.CustomerID != before.CustomerID {
		t.Errorf("owner changed: %q -> %q", before.CustomerID, after.CustomerID)
	}
	if after.GuardrailID != before.GuardrailID {
		t.Errorf("guardrail changed: %q -> %q (Layer-1 scanner tamper!)", before.GuardrailID, after.GuardrailID)
	}
	if after.ControlID != before.ControlID {
		t.Errorf("control changed: %q -> %q", before.ControlID, after.ControlID)
	}

	// Also: B must not have created a rogue policy under A's agent id.
	if _, err := e.built.PolicyStore.GetPolicy(aAgent); err == nil {
		t.Errorf("a policy with id=%q was created (owner-reassignment / default-deny attack)", aAgent)
	}

	// Regression: the OWNER (A) can still update its own agent's governance.
	if status := putGovernance(t, srv, mintJWT(t, "gov-a"), aAgent, "gov-a-newguard", "gov-a-control"); status != http.StatusOK {
		t.Fatalf("owner governance update: status=%d, want 200", status)
	}
	updated, err := e.built.PolicyStore.GetPolicy(policyID)
	if err != nil {
		t.Fatalf("read A's policy after owner update: %v", err)
	}
	if updated.GuardrailID != "gov-a-newguard" || updated.ControlID != "gov-a-control" {
		t.Errorf("owner update didn't apply: guardrail=%q control=%q", updated.GuardrailID, updated.ControlID)
	}
	if updated.CustomerID != "gov-a" {
		t.Errorf("owner update changed customer_id to %q, want gov-a", updated.CustomerID)
	}
}
