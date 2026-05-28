//go:build integration

// HTTP-level integration tests for the 3 HIGH authorization fixes from the
// hot-path audit (sprint-02 tasks #17/#18/#19). Each fix gets a cross-tenant
// negative: customer A must never touch customer B's resource, and a client
// header must never widen the JWT's scope.
//
// Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//           go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/proxy"
	"github.com/onkernel/kernel/internal/token"
)

// authzServer wires the hot-path routes under test onto a fresh httptest
// server. /api/agents is wrapped in auth.AuthMiddleware (mirrors main.go) so
// the JWT's customer_id lands in the request context; the other routes
// authenticate internally (API key or requireJWT).
func authzServer(t *testing.T, built *proxy.Built) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/tokens", built.Handler.HandleTokenExchange)
	mux.HandleFunc("/api/approvals/decision", built.Handler.HandleApproveAction)
	mux.HandleFunc("/api/agents", auth.AuthMiddleware(built.Handler.HandleListAgents))
	mux.HandleFunc("/api/agents/register", built.Handler.HandleRegisterAgent)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func mintJWT(t *testing.T, customerID string) string {
	t.Helper()
	tok, err := auth.GenerateToken(customerID, customerID+"@example.com", "operator")
	if err != nil {
		t.Fatalf("GenerateToken(%s): %v", customerID, err)
	}
	return tok
}

func (e *envTest) agentOwner(t *testing.T, agentID string) string {
	t.Helper()
	var owner string
	if err := e.db.QueryRow(`SELECT customer_id FROM agents WHERE id = $1`, agentID).Scan(&owner); err != nil {
		t.Fatalf("lookup owner of agent %q: %v", agentID, err)
	}
	return owner
}

// #17 — the admin/activation gate must apply on the 3-step token path, not
// only the atomic /v1/agent-action path. A blocked customer's token request is
// refused at the gate (403) before a token is ever minted.
func TestHotpath17_BlockedCustomerCannotExchangeToken(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "blocked-tokenpath", plan.TierSandbox)
	srv := authzServer(t, e.built)

	// Admin blocks the customer after the fact.
	if _, err := e.db.Exec(`UPDATE customers SET blocked = TRUE WHERE id = $1`, "blocked-tokenpath"); err != nil {
		t.Fatalf("block customer: %v", err)
	}

	body, _ := json.Marshal(map[string]interface{}{
		"session_id": "irrelevant", "action": "execute_query", "target": "postgres", "params": map[string]interface{}{},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v1/tokens", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/tokens: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("blocked customer token exchange: status=%d, want 403; body=%s", resp.StatusCode, raw)
	}
}

// #18 — an approval may only be actioned by the customer that owns it. Customer
// B cannot approve customer A's pending action; the response is 404 (so B
// can't even confirm it exists) and the approval stays pending.
func TestHotpath18_CrossTenantApprovalRejected(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "tenant-a", plan.TierSandbox)
	e.seedCustomerWithAgent(t, "tenant-b", plan.TierSandbox)
	srv := authzServer(t, e.built)

	// Customer A has a pending approval.
	pending := e.built.ApprovalStore.CreatePending(
		"tenant-a", "tenant-a-bot", "wire_transfer",
		token.Scope{Action: "wire_transfer", Amount: 1000, Currency: "USD"},
		48*time.Hour,
		"chain-a", nil,
	)

	decide := func(jwt string) *http.Response {
		body, _ := json.Marshal(map[string]interface{}{"id": pending.ID, "approved": true})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/api/approvals/decision", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+jwt)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/approvals/decision: %v", err)
		}
		return resp
	}

	// Negative: customer B tries to approve A's request.
	respB := decide(mintJWT(t, "tenant-b"))
	respB.Body.Close()
	if respB.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant approve: status=%d, want 404", respB.StatusCode)
	}
	if got, _ := e.built.ApprovalStore.Get(pending.ID); got.Status != "pending" {
		t.Fatalf("after cross-tenant attempt, approval status=%q, want pending (B must not have mutated it)", got.Status)
	}

	// Positive: customer A (the owner) can approve.
	respA := decide(mintJWT(t, "tenant-a"))
	respA.Body.Close()
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("owner approve: status=%d, want 200", respA.StatusCode)
	}
	if got, _ := e.built.ApprovalStore.Get(pending.ID); got.Status != "approved" {
		t.Fatalf("after owner approve, status=%q, want approved", got.Status)
	}
}

// #19a — customer_id is derived from the JWT, never from a client X-Customer-ID
// header. An authenticated tenant A that sends X-Customer-ID: B must create the
// agent under A, not B.
func TestHotpath19_ListAgentsPostIgnoresCustomerHeader(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "tenant-a", plan.TierSandbox)
	e.seedCustomerWithAgent(t, "tenant-b", plan.TierSandbox)
	srv := authzServer(t, e.built)

	body, _ := json.Marshal(map[string]interface{}{"id": "spoofed-agent", "name": "Spoofed", "allowed_actions": []string{}})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/api/agents", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+mintJWT(t, "tenant-a"))
	req.Header.Set("X-Customer-ID", "tenant-b") // attempt to widen scope
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/agents: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		t.Fatalf("create agent: status=%d, want <400", resp.StatusCode)
	}
	if owner := e.agentOwner(t, "spoofed-agent"); owner != "tenant-a" {
		t.Fatalf("agent created under %q, want tenant-a (X-Customer-ID must not widen scope)", owner)
	}
}

// #19b — /api/agents/register now requires a JWT and scopes to its customer. An
// unauthenticated request is rejected; an authenticated A sending
// X-Customer-ID: B still registers under A.
func TestHotpath19_RegisterAgentRequiresJWTAndIgnoresHeader(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	e.seedCustomerWithAgent(t, "tenant-a", plan.TierSandbox)
	e.seedCustomerWithAgent(t, "tenant-b", plan.TierSandbox)
	srv := authzServer(t, e.built)

	// No JWT → 401.
	body, _ := json.Marshal(map[string]interface{}{"id": "noauth-agent", "name": "NoAuth"})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/api/agents/register", bytes.NewReader(body))
	req.Header.Set("X-Customer-ID", "tenant-b")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/agents/register (no jwt): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("register without JWT: status=%d, want 401", resp.StatusCode)
	}

	// JWT for A + spoofed header → registered under A.
	body2, _ := json.Marshal(map[string]interface{}{"id": "jwt-agent", "name": "JWT Agent"})
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/api/agents/register", bytes.NewReader(body2))
	req2.Header.Set("Authorization", "Bearer "+mintJWT(t, "tenant-a"))
	req2.Header.Set("X-Customer-ID", "tenant-b")
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("POST /api/agents/register (jwt): %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode >= 400 {
		t.Fatalf("register with JWT: status=%d, want <400", resp2.StatusCode)
	}
	if owner := e.agentOwner(t, "jwt-agent"); owner != "tenant-a" {
		t.Fatalf("agent registered under %q, want tenant-a (JWT wins over X-Customer-ID)", owner)
	}
}
