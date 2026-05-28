package policy

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/rego"
)

type Engine struct {
	mu         sync.RWMutex
	store      Store
	policies   map[string]*AgentPolicy // Cache by Policy ID
	agentLinks map[string][]string     // Agent ID -> []Policy ID
	guardrails map[string]*GuardrailSet
	controls   map[string]*ControlGroup
	regoMods   map[string]string // Agent ID -> Compiled Rego
}

func NewEngine(store Store) *Engine {
	return &Engine{
		store:      store,
		policies:   make(map[string]*AgentPolicy),
		agentLinks: make(map[string][]string),
		guardrails: make(map[string]*GuardrailSet),
		controls:   make(map[string]*ControlGroup),
		regoMods:   make(map[string]string),
	}
}

func (e *Engine) RegisterPolicy(p *AgentPolicy) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policies[p.ID] = p
	
	// Persist to DB if store is available
	if e.store != nil {
		return e.store.SavePolicy(p)
	}
	return nil
}

func (e *Engine) AttachPolicy(agentID, policyID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	
	links := e.agentLinks[agentID]
	found := false
	for _, id := range links {
		if id == policyID {
			found = true
			break
		}
	}
	if !found {
		e.agentLinks[agentID] = append(links, policyID)
	}
	
	if e.store != nil {
		if err := e.store.AttachPolicy(agentID, policyID); err != nil {
			return err
		}
	}
	
	// Recompile for this agent
	e.recompileAgent(agentID)
	return nil
}

func (e *Engine) recompileAgent(agentID string) {
	links := e.agentLinks[agentID]
	var agentPolicies []*AgentPolicy
	for _, pid := range links {
		if p, ok := e.policies[pid]; ok {
			agentPolicies = append(agentPolicies, p)
		}
	}
	e.regoMods[agentID] = compileMultipleToRego(agentPolicies)
}

func (e *Engine) RegisterGuardrail(gr *GuardrailSet) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.guardrails[gr.ID] = gr
	if e.store != nil {
		return e.store.SaveGuardrail(gr)
	}
	return nil
}

func (e *Engine) RegisterControlGroup(cg *ControlGroup) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.controls[cg.ID] = cg
	if e.store != nil {
		return e.store.SaveControlGroup(cg)
	}
	return nil
}

func (e *Engine) GetPoliciesForAgent(agentID string) []*AgentPolicy {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Check if already in cache
	if _, ok := e.regoMods[agentID]; ok {
		var list []*AgentPolicy
		for _, pid := range e.agentLinks[agentID] {
			if p, ok := e.policies[pid]; ok {
				list = append(list, p)
			}
		}
		return list
	}

	// Load from DB
	if e.store != nil {
		policies, err := e.store.ListPoliciesForAgent(agentID)
		if err == nil {
			var pids []string
			for _, p := range policies {
				e.policies[p.ID] = p
				pids = append(pids, p.ID)
			}
			e.agentLinks[agentID] = pids
			e.recompileAgent(agentID)
			return policies
		}
	}
	return nil
}

func (e *Engine) GetGuardrail(id string) *GuardrailSet {
	e.mu.RLock()
	gr, ok := e.guardrails[id]
	e.mu.RUnlock()
	if ok {
		return gr
	}
	if e.store != nil {
		gr, err := e.store.GetGuardrail(id)
		if err == nil {
			e.RegisterGuardrail(gr)
			return gr
		}
	}
	return nil
}

func (e *Engine) GetControlGroup(id string) *ControlGroup {
	e.mu.RLock()
	cg, ok := e.controls[id]
	e.mu.RUnlock()
	if ok {
		return cg
	}
	if e.store != nil {
		cg, err := e.store.GetControlGroup(id)
		if err == nil {
			e.RegisterControlGroup(cg)
			return cg
		}
	}
	return nil
}

func compileMultipleToRego(policies []*AgentPolicy) string {
	var sb strings.Builder
	sb.WriteString("package kernel.policy\n\n")
	
	if len(policies) == 0 {
		return sb.String()
	}

	for _, p := range policies {
		for _, rule := range p.Rules {
			sb.WriteString(fmt.Sprintf("effects[%q] {\n", rule.Verdict))
			if rule.Action != "*" {
				sb.WriteString(fmt.Sprintf("\tinput.match.action == %q\n", rule.Action))
			}
			if rule.Condition != "" {
				sb.WriteString(fmt.Sprintf("\t%s\n", rule.Condition))
			}
			sb.WriteString("}\n\n")
		}
	}
	
	return sb.String()
}

type EvaluationResult struct {
	Approved     bool
	Verdict      string
	DenialReason string
}

func (e *Engine) Evaluate(ctx context.Context, agentID string, action string, params map[string]interface{}) (*EvaluationResult, error) {
	// Ensure policies are loaded
	policies := e.GetPoliciesForAgent(agentID)
	if len(policies) == 0 {
		return &EvaluationResult{Approved: false, DenialReason: "no_policy_found"}, nil
	}

	e.mu.RLock()
	regoCode := e.regoMods[agentID]
	e.mu.RUnlock()

	input := map[string]interface{}{
		"match":  map[string]interface{}{"action": action},
		"params": params,
	}

	query, err := rego.New(
		rego.Query("data.kernel.policy.effects"),
		rego.Module(agentID+".rego", regoCode),
	).PrepareForEval(ctx)

	if err != nil {
		return nil, err
	}

	rs, err := query.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, err
	}

	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return &EvaluationResult{Approved: false, DenialReason: "default_deny"}, nil
	}

	// The result is a set of keys in the 'effects' map/set
	effects, ok := rs[0].Expressions[0].Value.([]interface{})
	if !ok {
		return &EvaluationResult{Approved: false, DenialReason: "default_deny"}, nil
	}

	hasEffect := func(name string) bool {
		for _, e := range effects {
			if s, ok := e.(string); ok && s == name {
				return true
			}
		}
		return false
	}

	if hasEffect("REQUIRE_HUMAN") {
		return &EvaluationResult{Approved: true, Verdict: "REQUIRE_HUMAN"}, nil
	}
	if hasEffect("DENY") {
		return &EvaluationResult{Approved: false, Verdict: "DENY", DenialReason: "policy_denial"}, nil
	}
	if hasEffect("ALLOW") {
		return &EvaluationResult{Approved: true, Verdict: "ALLOW"}, nil
	}
	
	return &EvaluationResult{Approved: false, DenialReason: "default_deny"}, nil
}
