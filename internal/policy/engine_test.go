package policy

import (
	"context"
	"testing"
)

// mockStore is a minimal in-memory store for engine tests (no DB needed)
type mockStore struct {
	policies   map[string]*AgentPolicy
	guardrails map[string]*GuardrailSet
	controls   map[string]*ControlGroup
	links      map[string][]string // agentID -> policyIDs
}

func newMockStore() *mockStore {
	return &mockStore{
		policies:   make(map[string]*AgentPolicy),
		guardrails: make(map[string]*GuardrailSet),
		controls:   make(map[string]*ControlGroup),
		links:      make(map[string][]string),
	}
}

func (m *mockStore) GetPolicy(id string) (*AgentPolicy, error) { return m.policies[id], nil }
func (m *mockStore) GetGuardrail(id string) (*GuardrailSet, error) {
	return m.guardrails[id], nil
}
func (m *mockStore) GetControlGroup(id string) (*ControlGroup, error) {
	return m.controls[id], nil
}
func (m *mockStore) SavePolicy(p *AgentPolicy) error {
	m.policies[p.ID] = p
	return nil
}
func (m *mockStore) SaveGuardrail(gr *GuardrailSet) error {
	m.guardrails[gr.ID] = gr
	return nil
}
func (m *mockStore) SaveControlGroup(cg *ControlGroup) error {
	m.controls[cg.ID] = cg
	return nil
}
func (m *mockStore) AttachPolicy(agentID, policyID string) error {
	m.links[agentID] = append(m.links[agentID], policyID)
	return nil
}
func (m *mockStore) DetachPolicy(agentID, policyID string) error { return nil }
func (m *mockStore) ListPoliciesForAgent(agentID string) ([]*AgentPolicy, error) {
	var result []*AgentPolicy
	for _, pid := range m.links[agentID] {
		if p, ok := m.policies[pid]; ok {
			result = append(result, p)
		}
	}
	return result, nil
}
func (m *mockStore) ListPoliciesByCustomer(customerID string) ([]*AgentPolicy, error) {
	return nil, nil
}
func (m *mockStore) ListGuardrailsByCustomer(customerID string) ([]*GuardrailSet, error) {
	return nil, nil
}
func (m *mockStore) ListControlGroupsByCustomer(customerID string) ([]*ControlGroup, error) {
	return nil, nil
}

func setupEngine(rules []ABACRule) *Engine {
	store := newMockStore()
	e := NewEngine(store)
	p := &AgentPolicy{
		ID:    "pol-1",
		Name:  "Test Policy",
		Rules: rules,
	}
	e.RegisterPolicy(p)
	e.AttachPolicy("agent-1", "pol-1")
	return e
}

func TestEvaluate_AllowVerdict(t *testing.T) {
	e := setupEngine([]ABACRule{
		{Action: "list_orders", Verdict: "ALLOW"},
	})

	result, err := e.Evaluate(context.Background(), "agent-1", "list_orders", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Verdict != "ALLOW" {
		t.Errorf("verdict = %q, want ALLOW", result.Verdict)
	}
	if !result.Approved {
		t.Error("Approved = false, want true")
	}
}

func TestEvaluate_DenyVerdict(t *testing.T) {
	e := setupEngine([]ABACRule{
		{Action: "delete_account", Verdict: "DENY"},
	})

	result, err := e.Evaluate(context.Background(), "agent-1", "delete_account", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Verdict != "DENY" {
		t.Errorf("verdict = %q, want DENY", result.Verdict)
	}
	if result.Approved {
		t.Error("Approved = true, want false")
	}
}

func TestEvaluate_RequireHumanVerdict(t *testing.T) {
	e := setupEngine([]ABACRule{
		{Action: "initiate_refund", Verdict: "REQUIRE_HUMAN"},
	})

	result, err := e.Evaluate(context.Background(), "agent-1", "initiate_refund", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Verdict != "REQUIRE_HUMAN" {
		t.Errorf("verdict = %q, want REQUIRE_HUMAN", result.Verdict)
	}
	if !result.Approved {
		t.Error("Approved = false, want true (REQUIRE_HUMAN is approved pending human)")
	}
}

func TestEvaluate_NoPolicyDefaultDeny(t *testing.T) {
	store := newMockStore()
	e := NewEngine(store)

	result, err := e.Evaluate(context.Background(), "agent-no-policy", "anything", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Approved {
		t.Error("Approved = true for agent with no policy; want false")
	}
	if result.DenialReason != "no_policy_found" {
		t.Errorf("DenialReason = %q, want no_policy_found", result.DenialReason)
	}
}

func TestEvaluate_WildcardAction(t *testing.T) {
	// Wildcard rules generate a Rego rule with no body constraints.
	// OPA requires at least one statement — use a condition of "true" to express unconditional.
	e := setupEngine([]ABACRule{
		{Action: "*", Verdict: "ALLOW", Condition: "true"},
	})

	result, err := e.Evaluate(context.Background(), "agent-1", "any_action_at_all", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Verdict != "ALLOW" {
		t.Errorf("wildcard: verdict = %q, want ALLOW", result.Verdict)
	}
}

func TestEvaluate_UnmatchedActionDefaultDeny(t *testing.T) {
	e := setupEngine([]ABACRule{
		{Action: "list_orders", Verdict: "ALLOW"},
	})

	result, err := e.Evaluate(context.Background(), "agent-1", "delete_everything", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Approved {
		t.Error("Approved = true for unmatched action; want false (default deny)")
	}
}

func TestEvaluate_RequireHumanTakesPrecedenceOverAllow(t *testing.T) {
	e := setupEngine([]ABACRule{
		{Action: "initiate_refund", Verdict: "ALLOW"},
		{Action: "initiate_refund", Verdict: "REQUIRE_HUMAN"},
	})

	result, err := e.Evaluate(context.Background(), "agent-1", "initiate_refund", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Verdict != "REQUIRE_HUMAN" {
		t.Errorf("verdict = %q, want REQUIRE_HUMAN (should take precedence)", result.Verdict)
	}
}

func TestEvaluate_DenyTakesPrecedenceOverAllow(t *testing.T) {
	e := setupEngine([]ABACRule{
		{Action: "transfer_funds", Verdict: "ALLOW"},
		{Action: "transfer_funds", Verdict: "DENY"},
	})

	result, err := e.Evaluate(context.Background(), "agent-1", "transfer_funds", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if result.Approved {
		t.Error("Approved = true when both ALLOW and DENY match; DENY should win")
	}
}

func TestEvaluate_MultiplePolicies(t *testing.T) {
	store := newMockStore()
	e := NewEngine(store)

	p1 := &AgentPolicy{ID: "pol-1", Name: "Orders", Rules: []ABACRule{
		{Action: "list_orders", Verdict: "ALLOW"},
	}}
	p2 := &AgentPolicy{ID: "pol-2", Name: "Refunds", Rules: []ABACRule{
		{Action: "initiate_refund", Verdict: "REQUIRE_HUMAN"},
	}}

	e.RegisterPolicy(p1)
	e.RegisterPolicy(p2)
	e.AttachPolicy("agent-multi", "pol-1")
	e.AttachPolicy("agent-multi", "pol-2")

	// First action covered by pol-1
	r1, err := e.Evaluate(context.Background(), "agent-multi", "list_orders", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if r1.Verdict != "ALLOW" {
		t.Errorf("list_orders verdict = %q, want ALLOW", r1.Verdict)
	}

	// Second action covered by pol-2
	r2, err := e.Evaluate(context.Background(), "agent-multi", "initiate_refund", nil)
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if r2.Verdict != "REQUIRE_HUMAN" {
		t.Errorf("initiate_refund verdict = %q, want REQUIRE_HUMAN", r2.Verdict)
	}
}

func TestEngine_RegisterAndGetGuardrail(t *testing.T) {
	store := newMockStore()
	e := NewEngine(store)

	gr := &GuardrailSet{ID: "gr-1", Name: "Test Guardrail"}
	e.RegisterGuardrail(gr)

	got := e.GetGuardrail("gr-1")
	if got == nil {
		t.Fatal("GetGuardrail returned nil")
	}
	if got.Name != "Test Guardrail" {
		t.Errorf("Name = %q, want %q", got.Name, "Test Guardrail")
	}
}

func TestEngine_RegisterAndGetControlGroup(t *testing.T) {
	store := newMockStore()
	e := NewEngine(store)

	cg := &ControlGroup{ID: "cg-1", Name: "Test Controls"}
	e.RegisterControlGroup(cg)

	got := e.GetControlGroup("cg-1")
	if got == nil {
		t.Fatal("GetControlGroup returned nil")
	}
	if got.Name != "Test Controls" {
		t.Errorf("Name = %q, want %q", got.Name, "Test Controls")
	}
}
