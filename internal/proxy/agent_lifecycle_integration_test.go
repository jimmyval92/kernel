//go:build integration

// A2A agent lifecycle (migration 000043): proxy-gate block enforcement, the
// operator block/flag endpoint, and the auto-flag when an orchestrator pushes a
// delegated child past its own policy.
package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
)

func agentByID(e *envTest, customerID, id string) (identity.Agent, bool) {
	for _, a := range e.built.AgentStore.ListByCustomer(customerID) {
		if a.ID == id {
			return a, true
		}
	}
	return identity.Agent{}, false
}

// A blocked agent is refused at the proxy gate — it can't get a decision through
// Kernel even though it's still "running" externally.
func TestAgentBlock_DeniedAtGate(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "block-co", plan.TierEnterprise)

	// Works before blocking.
	if st, _, _ := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "1"}); st >= 400 {
		t.Fatalf("pre-block action status=%d, want <400", st)
	}

	if err := e.built.AgentStore.SetBlocked("block-co-bot", true); err != nil {
		t.Fatalf("SetBlocked: %v", err)
	}

	st, _, body := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "2"})
	if st != http.StatusForbidden {
		t.Fatalf("blocked action status=%d, want 403", st)
	}
	if r, _ := body["reason"].(string); !strings.Contains(strings.ToLower(r), "blocked") {
		t.Fatalf("reason=%q, want a 'blocked' message", r)
	}
	if n := e.countEvents(t, "block-co", "agent_blocked"); n < 1 {
		t.Fatalf("agent_blocked events=%d, want >=1", n)
	}
}

// The operator endpoint blocks an agent (tenant-scoped) and refuses cross-tenant.
func TestAgentBlock_Endpoint(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	_ = e.seedCustomerWithAgent(t, "ep-co", plan.TierEnterprise)

	call := func(jwtCustomer, agentID, jsonBody string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/agents/"+agentID+"/block", strings.NewReader(jsonBody))
		req.Header.Set("Authorization", "Bearer "+mintJWT(t, jwtCustomer))
		rec := httptest.NewRecorder()
		e.built.Handler.HandleSetAgentLifecycle(rec, req)
		return rec.Code
	}

	if code := call("ep-co", "ep-co-bot", `{"blocked":true}`); code != http.StatusOK {
		t.Fatalf("block status=%d, want 200", code)
	}
	if a, _ := agentByID(e, "ep-co", "ep-co-bot"); !a.Blocked {
		t.Fatal("agent not blocked after endpoint call")
	}
	// Cross-tenant: another customer can't block ep-co's agent → 404.
	_ = e.seedCustomerWithAgent(t, "ep-other", plan.TierEnterprise)
	if code := call("ep-other", "ep-co-bot", `{"blocked":true}`); code != http.StatusNotFound {
		t.Fatalf("cross-tenant block status=%d, want 404", code)
	}
}

// The headline: an orchestrator delegates an action the child's own policy
// forbids → the child is auto-flagged + an a2a_scope_violation is recorded.
func TestA2AScopeViolation_FlagsChild(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	const cust = "flag-co"
	if err := e.built.CustomerStore.CreateCustomer(cust, "Flag Co", "", plan.TierEnterprise); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}
	orchKey, _ := e.seedAgentWithAnchors(t, cust, "orchestrator", nil) // always-allow

	// Child whose policy ALLOWS only query_records — anything else default-denies.
	kycKey, kycHash := identity.GenerateAPIKey(identity.KeyEnvProduction, cust, "kyc")
	if err := e.built.AgentStore.Register(identity.Agent{
		ID: cust + "-kyc", Name: "KYC", CustomerID: cust, WorkspaceID: cust + "-prod",
		KeyHash: kycHash, OrchestratorID: cust + "-orchestrator",
	}, cust); err != nil {
		t.Fatalf("register child: %v", err)
	}
	pol := &policy.AgentPolicy{
		ID: cust + "-kyc-policy", Name: "KYC", CustomerID: cust, WorkspaceID: cust + "-prod",
		AgentID: cust + "-kyc", Rules: []policy.ABACRule{{Action: "query_records", Condition: "true", Verdict: "ALLOW"}},
	}
	if err := e.built.Engine.RegisterPolicy(pol); err != nil {
		t.Fatalf("RegisterPolicy: %v", err)
	}
	if err := e.built.Engine.AttachPolicy(cust+"-kyc", pol.ID); err != nil {
		t.Fatalf("AttachPolicy: %v", err)
	}

	// Orchestrator root decision.
	_, body := e.postDelegated(t, orchKey, "", "data_access", "execute_query", "postgres", map[string]interface{}{"q": "0"})
	root, _ := body["decision_id"].(string)
	if root == "" {
		t.Fatalf("no root decision_id: %+v", body)
	}

	// Child delegates an action its policy forbids (delete_record → default-deny).
	st, dbody := e.postDelegated(t, kycKey, root, "data_access", "delete_record", "postgres", map[string]interface{}{"id": "x"})
	if st < 400 {
		t.Fatalf("forbidden delegated action status=%d, want >=400 (denied)", st)
	}
	_ = dbody

	// Child is now flagged, and a scope-violation event was recorded.
	a, ok := agentByID(e, cust, cust+"-kyc")
	if !ok || !a.Flagged {
		t.Fatalf("child not flagged after scope violation (flagged=%v, reason=%q)", a.Flagged, a.FlagReason)
	}
	if n := e.countEvents(t, cust, "a2a_scope_violation"); n < 1 {
		t.Fatalf("a2a_scope_violation events=%d, want >=1", n)
	}
}
