//go:build integration

// End-to-end A2A delegation chain (W4.2) — the demo proof for agent-to-agent.
// Drives /v1/agent-action with X-Kernel-Parent-Decision-Id and asserts the
// delegated (child) decision row is chained to its parent: parent_audit_id +
// parent_agent_id + delegation_depth are stamped, and the child's
// regulatory_anchor is the UNION of the parent's anchors and the child policy's.
// Also pins the security boundary: a cross-tenant or unknown parent yields an
// IDENTICAL 404 to the caller (no existence fingerprinting — lessons.md #53),
// distinguished only by the internal audit event.
//
//	Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//	          go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
)

// seedAgentWithAnchors registers an additional agent (+ always-allow policy
// carrying the given regulatory anchors + a postgres target) under an existing
// customer. Returns the agent's API key and id. Lets a single test stand up a
// delegator and a delegatee with distinct anchors so the UNION is observable.
func (e *envTest) seedAgentWithAnchors(t *testing.T, customerID, suffix string, anchors []string) (string, string) {
	t.Helper()
	workspaceID := customerID + "-prod"
	agentID := customerID + "-" + suffix

	apiKey, keyHash := identity.GenerateAPIKey(identity.KeyEnvProduction, customerID, suffix)
	agent := identity.Agent{
		ID:          agentID,
		Name:        "Agent " + suffix,
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		KeyHash:     keyHash,
	}
	if err := e.built.AgentStore.Register(agent, customerID); err != nil {
		t.Fatalf("Register agent %s: %v", agentID, err)
	}
	pol := &policy.AgentPolicy{
		ID:             agentID + "-policy",
		Name:           "Policy " + suffix,
		CustomerID:     customerID,
		WorkspaceID:    workspaceID,
		AgentID:        agentID,
		Rules:          []policy.ABACRule{{Action: "*", Condition: "true", Verdict: "ALLOW"}},
		RegulatoryRefs: anchors,
	}
	if err := e.built.Engine.RegisterPolicy(pol); err != nil {
		t.Fatalf("RegisterPolicy %s: %v", pol.ID, err)
	}
	if err := e.built.Engine.AttachPolicy(agentID, pol.ID); err != nil {
		t.Fatalf("AttachPolicy %s: %v", agentID, err)
	}
	if err := e.built.CustomerStore.UpsertTarget(customer.Target{
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		Name:        "postgres",
		URL:         e.mockSrv.URL,
	}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}
	return apiKey, agentID
}

// postDelegated is postAgentAction with an X-Kernel-Parent-Decision-Id header,
// i.e. an action delegated by parentDecisionID. parentDecisionID="" sends no
// header (the single-agent path).
func (e *envTest) postDelegated(t *testing.T, apiKey, parentDecisionID, intent, action, target string, params map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"action": action, "target": target, "params": params})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, e.proxySrv.URL+"/v1/agent-action", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Session-Intent", intent)
	if parentDecisionID != "" {
		req.Header.Set("X-Kernel-Parent-Decision-Id", parentDecisionID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST delegated: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var b map[string]interface{}
	json.Unmarshal(raw, &b)
	return resp.StatusCode, b
}

// rowChain reads the delegation linkage + anchors off a decision row.
func (e *envTest) rowChain(t *testing.T, decisionID string) (parentAudit, parentAgent string, depth int, anchors []string) {
	t.Helper()
	var pa, pg sql.NullString
	var d sql.NullInt64
	var anc []byte // regulatory_anchor is TEXT[]; read via array_to_json for a stable decode
	err := e.db.QueryRow(`
		SELECT parent_audit_id, parent_agent_id, delegation_depth,
		       COALESCE(array_to_json(regulatory_anchor)::text, '[]')
		FROM audit_events WHERE id = $1`, decisionID).Scan(&pa, &pg, &d, &anc)
	if err != nil {
		t.Fatalf("rowChain(%s): %v", decisionID, err)
	}
	_ = json.Unmarshal(anc, &anchors)
	return pa.String, pg.String, int(d.Int64), anchors
}

// The headline A2A proof: a delegated decision is chained to its parent and its
// regulatory framing is the union of parent + child. Depth increments per hop.
func TestA2ADelegation_StampsParentLinkageAndUnionsAnchors(t *testing.T) {
	e := setupEnv(t)
	defer e.close()

	const cust = "a2a-chain"
	if err := e.built.CustomerStore.CreateCustomer(cust, "A2A Chain Co", "", plan.TierEnterprise); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}
	// Orchestrator (delegator) carries Consumer-Duty + GDPR; the KYC worker
	// (delegatee) carries GDPR (overlap, must dedup) + SYSC.
	orchKey, orchID := e.seedAgentWithAnchors(t, cust, "orchestrator", []string{"fca:consumer-duty:6.2", "gdpr:art-22"})
	kycKey, _ := e.seedAgentWithAnchors(t, cust, "kyc", []string{"gdpr:art-22", "fca:sysc-6"})

	// 1. Parent (root) decision — no parent header, depth 0.
	st, body := e.postDelegated(t, orchKey, "", "data_access", "execute_query", "postgres", map[string]interface{}{"q": "lookup"})
	if st >= 400 {
		t.Fatalf("parent decision status=%d body=%+v", st, body)
	}
	parentID, _ := body["decision_id"].(string)
	if parentID == "" {
		t.Fatalf("parent: missing decision_id: %+v", body)
	}
	if _, _, depth, _ := e.rowChain(t, parentID); depth != 0 {
		t.Fatalf("root decision delegation_depth=%d, want 0", depth)
	}

	// 2. KYC worker acts under the orchestrator's decision (depth 1).
	st, body = e.postDelegated(t, kycKey, parentID, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "verify"})
	if st >= 400 {
		t.Fatalf("delegated decision status=%d body=%+v", st, body)
	}
	childID, _ := body["decision_id"].(string)
	if childID == "" {
		t.Fatalf("child: missing decision_id: %+v", body)
	}

	pa, pg, depth, anchors := e.rowChain(t, childID)
	if pa != parentID {
		t.Fatalf("child parent_audit_id=%q, want parent decision_id %q", pa, parentID)
	}
	if pg != orchID {
		t.Fatalf("child parent_agent_id=%q, want orchestrator %q", pg, orchID)
	}
	if depth != 1 {
		t.Fatalf("child delegation_depth=%d, want 1", depth)
	}
	// UNION, parent anchors first, deduped.
	want := []string{"fca:consumer-duty:6.2", "gdpr:art-22", "fca:sysc-6"}
	if !equalStrings(anchors, want) {
		t.Fatalf("child regulatory_anchor=%v, want union %v", anchors, want)
	}

	// 3. A third hop chains to the child (depth 2) — recursive linkage holds.
	st, body = e.postDelegated(t, kycKey, childID, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "screen"})
	if st >= 400 {
		t.Fatalf("grandchild status=%d body=%+v", st, body)
	}
	grandID, _ := body["decision_id"].(string)
	if gpa, _, gdepth, _ := e.rowChain(t, grandID); gpa != childID || gdepth != 2 {
		t.Fatalf("grandchild parent_audit_id=%q depth=%d, want %q / 2", gpa, gdepth, childID)
	}

	// The whole customer chain stays cryptographically intact after delegation.
	if bad, err := e.built.AuditStore.VerifyChain(cust); err != nil || bad != -1 {
		t.Fatalf("VerifyChain(%s) bad=%d err=%v, want -1/nil", cust, bad, err)
	}
}

// Security boundary: referencing another tenant's decision is caller-identical
// to referencing a non-existent one (404 + same body); only the internal audit
// event flags the cross-tenant attempt, and no child decision is chained to the
// foreign parent.
func TestA2ADelegation_CrossTenantIsIdenticalToNotFound(t *testing.T) {
	e := setupEnv(t)
	defer e.close()

	victimKey := e.seedCustomerWithAgent(t, "a2a-victim", plan.TierEnterprise)
	attackerKey := e.seedCustomerWithAgent(t, "a2a-attacker", plan.TierEnterprise)

	// Victim makes a real decision.
	st, body := e.postDelegated(t, victimKey, "", "data_access", "execute_query", "postgres", map[string]interface{}{"q": "v"})
	if st >= 400 {
		t.Fatalf("victim decision status=%d", st)
	}
	victimDecision, _ := body["decision_id"].(string)
	if victimDecision == "" {
		t.Fatalf("victim missing decision_id: %+v", body)
	}

	// Attacker delegates from the victim's decision id (cross-tenant) ...
	xStatus, xBody := e.postDelegated(t, attackerKey, victimDecision, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "a"})
	// ... and from a fabricated id (not-found).
	nfStatus, nfBody := e.postDelegated(t, attackerKey, "decision-does-not-exist", "data_access", "execute_query", "postgres", map[string]interface{}{"q": "a"})

	if xStatus != http.StatusNotFound || nfStatus != http.StatusNotFound {
		t.Fatalf("cross-tenant=%d not-found=%d, want both 404 (no existence fingerprinting)", xStatus, nfStatus)
	}
	if xr, _ := xBody["reason"].(string); xr != nfBody["reason"] {
		t.Fatalf("cross-tenant reason %q != not-found reason %q — responses must be identical", xr, nfBody["reason"])
	}

	// Internal audit DID distinguish them, scoped to the attacker.
	if n := e.countEvents(t, "a2a-attacker", "a2a_cross_tenant_rejected"); n != 1 {
		t.Fatalf("a2a_cross_tenant_rejected rows=%d, want 1", n)
	}
	if n := e.countEvents(t, "a2a-attacker", "a2a_parent_not_found"); n != 1 {
		t.Fatalf("a2a_parent_not_found rows=%d, want 1", n)
	}

	// No attacker decision was chained to the victim's decision.
	var leaked int
	if err := e.db.QueryRow(
		`SELECT COUNT(*) FROM audit_events WHERE parent_audit_id=$1`, victimDecision,
	).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("%d rows chained to the victim's decision across the tenant boundary, want 0", leaked)
	}
}

// The depth cap stops runaway delegation loops before topology detection exists.
func TestA2ADelegation_DepthCapRejects(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "a2a-depth", plan.TierEnterprise)

	// Build a chain up to the cap (10). decision_id at depth d feeds the next hop.
	_, body := e.postDelegated(t, apiKey, "", "data_access", "execute_query", "postgres", map[string]interface{}{"q": "0"})
	prev, _ := body["decision_id"].(string)
	for d := 1; d <= 10; d++ {
		st, b := e.postDelegated(t, apiKey, prev, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "x"})
		if st >= 400 {
			t.Fatalf("hop %d unexpectedly rejected: status=%d (cap is 10, depth %d should be allowed)", d, st, d)
		}
		prev, _ = b["decision_id"].(string)
	}
	// prev is now a depth-10 decision; one more hop must be refused.
	st, _ := e.postDelegated(t, apiKey, prev, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "over"})
	if st != http.StatusBadRequest {
		t.Fatalf("delegation past depth cap: status=%d, want 400", st)
	}
	if n := e.countEvents(t, "a2a-depth", "a2a_depth_exceeded"); n != 1 {
		t.Fatalf("a2a_depth_exceeded rows=%d, want 1", n)
	}
}

// The chain-query store method (backing GET /api/audit/chain) walks the
// delegation subtree from a root decision and is pinned to the caller's tenant
// at every level of the recursive CTE.
func TestAuditChain_WalksSubtreeScopedToTenant(t *testing.T) {
	e := setupEnv(t)
	defer e.close()

	const cust = "chain-walk"
	if err := e.built.CustomerStore.CreateCustomer(cust, "Chain Co", "", plan.TierEnterprise); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}
	orchKey, _ := e.seedAgentWithAnchors(t, cust, "orchestrator", []string{"fca:consumer-duty:6.2"})
	kycKey, _ := e.seedAgentWithAnchors(t, cust, "kyc", []string{"fca:sysc-6"})

	// root (depth 0) → child (depth 1) → grandchild (depth 2).
	_, b := e.postDelegated(t, orchKey, "", "data_access", "execute_query", "postgres", map[string]interface{}{"q": "0"})
	root, _ := b["decision_id"].(string)
	_, b = e.postDelegated(t, kycKey, root, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "1"})
	child, _ := b["decision_id"].(string)
	_, b = e.postDelegated(t, kycKey, child, "data_access", "execute_query", "postgres", map[string]interface{}{"q": "2"})
	grand, _ := b["decision_id"].(string)

	chain, err := e.built.AuditStore.ChainFrom(cust, root)
	if err != nil {
		t.Fatalf("ChainFrom: %v", err)
	}
	// The three token_issued decision rows must all be present in the subtree.
	depthByID := map[string]int{}
	for _, en := range chain {
		if en.Event == "token_issued" {
			depthByID[en.ID] = en.DelegationDepth
		}
	}
	for id, want := range map[string]int{root: 0, child: 1, grand: 2} {
		if got, ok := depthByID[id]; !ok || got != want {
			t.Fatalf("chain decision %q depth=%d present=%v, want depth %d present", id, got, ok, want)
		}
	}

	// Walking from the middle returns only the subtree below it (root excluded).
	mid, err := e.built.AuditStore.ChainFrom(cust, child)
	if err != nil {
		t.Fatalf("ChainFrom(child): %v", err)
	}
	for _, en := range mid {
		if en.ID == root {
			t.Fatal("ChainFrom(child) leaked the root (walk must go downward, not up)")
		}
	}

	// Cross-tenant root → empty (no rows, no existence signal).
	otherKey := e.seedCustomerWithAgent(t, "chain-other", plan.TierEnterprise)
	_ = otherKey
	foreign, err := e.built.AuditStore.ChainFrom("chain-other", root)
	if err != nil {
		t.Fatalf("ChainFrom(cross-tenant): %v", err)
	}
	if len(foreign) != 0 {
		t.Fatalf("cross-tenant ChainFrom returned %d rows, want 0 (tenant pin must hold at every CTE level)", len(foreign))
	}
}

func (e *envTest) countEvents(t *testing.T, customerID, event string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRow(
		`SELECT COUNT(*) FROM audit_events WHERE customer_id=$1 AND event=$2`, customerID, event,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
