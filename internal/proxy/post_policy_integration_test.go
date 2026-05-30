//go:build integration

// HTTP-level integration tests for POST /api/policies hardening (slice 3 prep
// for the comprehensive demo Makefile). Three behaviours land alongside the
// demo plumbing and need a regression guard:
//
//  1. X-Workspace-Kind drives the stored workspace_id — not the body, not
//     empty. Before this change, the POST branch trusted the body's
//     WorkspaceID (always "") so created policies were workspace-less and
//     excluded by the workspace filter.
//  2. Cross-tenant id collision returns HTTP 409, not 500. SavePolicy's WHERE
//     guard (fix #20) blocks the overwrite; the handler now recognises that
//     specific error string and returns a clean 409 so callers can distinguish
//     "id taken" from a server error.
//  3. Customer comes from JWT claims, not the body (body-trust safe — same
//     family as fix #19). The body's customer_id is ignored.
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

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/proxy"
)

// policiesServer wires /api/policies behind auth.AuthMiddleware, mirroring
// main.go:205. Reusable across the tests in this file.
func policiesServer(t *testing.T, built *proxy.Built) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/policies", auth.AuthMiddleware(built.Handler.HandleListPolicies))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// postPolicy fires a single create request and returns (status, body). Sets
// the JWT and (if non-empty) the X-Workspace-Kind header — same as the
// dashboard / make demo-generate-policy would.
func postPolicy(t *testing.T, srv *httptest.Server, jwt, workspaceKind string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/api/policies", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	if workspaceKind != "" {
		req.Header.Set("X-Workspace-Kind", workspaceKind)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/policies: %v", err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	_ = json.Unmarshal(rawResp, &parsed)
	if parsed == nil {
		parsed = map[string]any{"_raw": string(rawResp)}
	}
	return resp.StatusCode, parsed
}

// Behaviour 1: X-Workspace-Kind: sandbox → DB row's workspace_id = "<cust>-sandbox".
// Body's workspace_id is ignored (would be "" anyway). Same for prod.
func TestPostPolicy_WorkspaceIDFromHeader(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	if err := e.built.CustomerStore.CreateCustomer("acme", "Acme Test", "", plan.TierSandbox); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}

	srv := policiesServer(t, e.built)
	jwt := mintJWT(t, "acme")

	// POST with X-Workspace-Kind: sandbox.
	status, _ := postPolicy(t, srv, jwt, "sandbox", map[string]any{
		"id":    "acme-sandbox-pol",
		"name":  "Sandbox-scoped",
		"rules": []map[string]any{{"action": "wire_transfer", "condition": "true", "verdict": "ALLOW"}},
	})
	if status != http.StatusCreated {
		t.Fatalf("sandbox POST: got %d, want 201", status)
	}
	var ws string
	if err := e.db.QueryRow(`SELECT workspace_id FROM policies WHERE id=$1`, "acme-sandbox-pol").Scan(&ws); err != nil {
		t.Fatalf("read workspace_id: %v", err)
	}
	if ws != "acme-sandbox" {
		t.Errorf("workspace_id: got %q, want %q", ws, "acme-sandbox")
	}

	// POST again with X-Workspace-Kind: prod (different id).
	status, _ = postPolicy(t, srv, jwt, "prod", map[string]any{
		"id":    "acme-prod-pol",
		"name":  "Prod-scoped",
		"rules": []map[string]any{{"action": "wire_transfer", "condition": "true", "verdict": "ALLOW"}},
	})
	if status != http.StatusCreated {
		t.Fatalf("prod POST: got %d, want 201", status)
	}
	if err := e.db.QueryRow(`SELECT workspace_id FROM policies WHERE id=$1`, "acme-prod-pol").Scan(&ws); err != nil {
		t.Fatalf("read workspace_id: %v", err)
	}
	if ws != "acme-prod" {
		t.Errorf("workspace_id: got %q, want %q", ws, "acme-prod")
	}
}

// Behaviour 2: rival tenant POSTing with an id that already belongs to acme
// gets HTTP 409 (not 500). SavePolicy's WHERE guard from fix #20 prevents the
// overwrite; the handler translates that error into a clean 409 so a demo
// script / dashboard can react to "id taken" without sniffing error strings.
// Also implicitly verifies behaviour 3 — even if the rival's body said
// "customer_id":"acme", the handler force-sets it to claims.CustomerID
// ("rival-co"), so a same-id collision must be triggered the same way as
// in production: by trying to overwrite acme's row.
func TestPostPolicy_CrossTenantReturns409(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	if err := e.built.CustomerStore.CreateCustomer("acme", "Acme Test", "", plan.TierSandbox); err != nil {
		t.Fatalf("CreateCustomer acme: %v", err)
	}
	if err := e.built.CustomerStore.CreateCustomer("rival-co", "Rival Co", "", plan.TierSandbox); err != nil {
		t.Fatalf("CreateCustomer rival-co: %v", err)
	}

	srv := policiesServer(t, e.built)
	acmeJWT := mintJWT(t, "acme")
	rivalJWT := mintJWT(t, "rival-co")

	// 1. Acme creates a policy id=shared-id.
	status, _ := postPolicy(t, srv, acmeJWT, "sandbox", map[string]any{
		"id":    "shared-id",
		"name":  "Acme policy",
		"rules": []map[string]any{{"action": "wire_transfer", "condition": "true", "verdict": "ALLOW"}},
	})
	if status != http.StatusCreated {
		t.Fatalf("acme POST: got %d, want 201", status)
	}

	// 2. Rival tries to POST with the SAME id. Even though it sets a
	// body customer_id, the handler ignores it and uses claims.CustomerID =
	// "rival-co". SavePolicy's WHERE guard rejects the cross-tenant overwrite.
	status, body := postPolicy(t, srv, rivalJWT, "sandbox", map[string]any{
		"id":          "shared-id",
		"name":        "Rival hostile",
		"customer_id": "acme", // body-trust attack: should be ignored
		"rules":       []map[string]any{{"action": "wire_transfer", "condition": "true", "verdict": "ALLOW"}},
	})
	if status != http.StatusConflict {
		t.Fatalf("rival cross-tenant POST: got %d, want 409 (body=%v)", status, body)
	}

	// 3. Acme's row is unchanged (customer_id still acme, name unchanged).
	var ownerCustomer, policyName string
	if err := e.db.QueryRow(`SELECT customer_id, name FROM policies WHERE id=$1`, "shared-id").Scan(&ownerCustomer, &policyName); err != nil {
		t.Fatalf("read acme policy: %v", err)
	}
	if ownerCustomer != "acme" {
		t.Errorf("policy owner: got %q, want %q (rival owned it!)", ownerCustomer, "acme")
	}
	if policyName != "Acme policy" {
		t.Errorf("policy name: got %q, want %q (rival mutated it!)", policyName, "Acme policy")
	}
}
