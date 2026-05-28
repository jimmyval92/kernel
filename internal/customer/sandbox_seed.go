package customer

// Per-customer sandbox seeder. When the admin dashboard activates a customer
// (POST /api/admin/customers/{id}/activate), this populates the customer's
// sandbox workspace with realistic test data so the dashboard isn't empty on
// day 1:
//   - 3 demo agents (varying roles)
//   - 2 demo policies (always-allow + wire-transfer tiered approval)
//   - 50 audit_events spread across the last 7 days, mixing verdicts
//   - 1 pending approval awaiting human decision
//
// Mirrors the structure of internal/playground/seed.go but parameterised by
// customer. Idempotent — re-running on an already-seeded sandbox is safe.

import (
	"fmt"
	"log/slog"
	"math/rand"
	"time"

	"github.com/google/uuid"

	"github.com/onkernel/kernel/internal/approval"
	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/token"
)

// SandboxSeedResult reports what got created so the admin endpoint can echo
// the API keys back to the caller (which they'll hand to the customer).
type SandboxSeedResult struct {
	WorkspaceID string            `json:"workspace_id"`
	Agents      []SeededAgent     `json:"agents"`
	Policies    []string          `json:"policies"`
	AuditEvents int               `json:"audit_events"`
	PendingID   string            `json:"pending_approval_id"`
}

// SeededAgent carries the per-agent API key — returned ONCE at seed time;
// not recoverable later because we only store the bcrypt hash.
type SeededAgent struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	APIKey string `json:"api_key"`
}

// SeedSandbox populates the customer's sandbox workspace. The customer + its
// `<customer_id>-sandbox` workspace must already exist (CreateCustomer does
// this in the same tx as the customer row).
//
// Audit fixtures span the past 7 days. They're written via the audit pipeline
// so the dashboard's "live mode" SSE stream fires the same way it would for
// real traffic.
func SeedSandbox(
	cs *Store,
	as identity.AgentStore,
	engine *policy.Engine,
	approvalStore approval.ApprovalStore,
	customerID string,
) (*SandboxSeedResult, error) {
	workspaceID := cs.WorkspaceID(customerID, "sandbox")
	if workspaceID == "" {
		return nil, fmt.Errorf("SeedSandbox: workspace_id resolution failed for %q", customerID)
	}

	// 1. Shared guardrail — same scanners as playground so the demo policies
	//    are actually defended at Layer 1.
	guardrail := &policy.GuardrailSet{
		ID:         customerID + "-sandbox-scanners",
		Name:       "Sandbox Scanners",
		CustomerID: customerID,
	}
	guardrail.Scanners.PII.Enabled = true
	guardrail.Scanners.Secrets.Enabled = true
	guardrail.Scanners.Injection.Enabled = true
	if err := engine.RegisterGuardrail(guardrail); err != nil {
		return nil, fmt.Errorf("SeedSandbox: register guardrail: %w", err)
	}

	// 2. Two policies — one permissive (for the read-only data agent), one
	//    tiered (for the payments agent so the customer can see HITL fire).
	policies := []*policy.AgentPolicy{
		{
			ID:          customerID + "-sandbox-readonly",
			Name:        "Read-only Data Access",
			CustomerID:  customerID,
			WorkspaceID: workspaceID,
			GuardrailID: guardrail.ID,
			Rules:       []policy.ABACRule{{Action: "*", Condition: "true", Verdict: "ALLOW"}},
		},
		{
			ID:          customerID + "-sandbox-payments",
			Name:        "Payments — Tiered Approval",
			CustomerID:  customerID,
			WorkspaceID: workspaceID,
			GuardrailID: guardrail.ID,
			// Same Rego path lesson as playground: input.params.amount, not input.amount.
			Rules: []policy.ABACRule{
				{Action: "wire_transfer", Condition: "input.params.amount <= 1000", Verdict: "ALLOW"},
				{Action: "wire_transfer", Condition: "input.params.amount > 1000\n\tinput.params.amount <= 10000", Verdict: "REQUIRE_HUMAN"},
				{Action: "wire_transfer", Condition: "input.params.amount > 10000", Verdict: "DENY"},
			},
		},
	}
	for _, p := range policies {
		if err := engine.RegisterPolicy(p); err != nil {
			return nil, fmt.Errorf("SeedSandbox: register policy %s: %w", p.ID, err)
		}
	}

	// 3. Three agents — one per concrete role. Each gets a sandbox-prefixed
	//    key (ok_sand_…) so the customer can visually distinguish from prod.
	agentSpecs := []struct {
		id       string
		name     string
		policyID string
	}{
		{customerID + "-sandbox-reader", "Demo Reader Bot", policies[0].ID},
		{customerID + "-sandbox-payer", "Demo Payments Bot", policies[1].ID},
		{customerID + "-sandbox-analyst", "Demo Analytics Bot", policies[0].ID},
	}
	seededAgents := make([]SeededAgent, 0, len(agentSpecs))
	for _, spec := range agentSpecs {
		apiKey, keyHash := identity.GenerateAPIKey(identity.KeyEnvSandbox, customerID, spec.id)
		a := identity.Agent{
			ID:          spec.id,
			Name:        spec.name,
			CustomerID:  customerID,
			WorkspaceID: workspaceID,
			KeyHash:     keyHash,
		}
		if err := as.Register(a, customerID); err != nil {
			return nil, fmt.Errorf("SeedSandbox: register agent %s: %w", spec.id, err)
		}
		if err := engine.AttachPolicy(spec.id, spec.policyID); err != nil {
			return nil, fmt.Errorf("SeedSandbox: attach policy: %w", err)
		}
		seededAgents = append(seededAgents, SeededAgent{ID: spec.id, Name: spec.name, APIKey: apiKey})
	}

	// 4. 50 fake audit events. Distributed over the last 7 days so the
	//    dashboard's volume chart isn't all clustered on day 0. Mix of
	//    allowed (60%), blocked (20%), denied (15%), escalated (5%).
	//    Deterministic seed → predictable demo, reseed-friendly.
	r := rand.New(rand.NewSource(int64(hash(customerID))))
	const totalEvents = 50
	for i := 0; i < totalEvents; i++ {
		spec := agentSpecs[i%len(agentSpecs)]
		offset := time.Duration(r.Intn(7*24*60)) * time.Minute // anywhere in last 7 days
		ts := time.Now().Add(-offset)
		event := pickDemoEvent(r)
		audit.Log(audit.AuditEntry{
			ID:          uuid.New().String(),
			// Task #16 — each synthetic event is its own atomic task, so it
			// gets a real chain_id (a fresh UUID, as the atomic action path
			// does). Previously ChainID was left empty, so every seeded row
			// shared the zero-value chain id and the dashboard grouped them
			// into one bogus "chain".
			ChainID:     uuid.New().String(),
			Timestamp:   ts.Format(time.RFC3339),
			Event:       event.event,
			AgentID:     spec.id,
			CustomerID:  customerID,
			WorkspaceID: workspaceID,
			Action:      event.action,
			Amount:      event.amount,
			Currency:    event.currency,
			Result:      event.result,
			Tags:        event.tags,
		})
	}

	// 5. One live pending approval so the customer sees the HITL UI populated.
	scope := token.Scope{
		ChainID: uuid.New().String(),
		Action:  "wire_transfer",
		Target:  "stripe",
		Amount:  5_000,
		Currency: "USD",
		Params:  map[string]interface{}{"amount": 5_000, "currency": "USD", "beneficiary_name": "Demo Vendor"},
	}
	// nil regulatory anchors — sandbox seed uses a tiered-approval policy
	// without explicit regulatory mapping; real customers attach refs via the
	// dashboard policy editor (W1.11). Slack-approval audit rows for this row
	// will carry `{}` instead of inheriting from a policy.
	pending := approvalStore.CreatePending(customerID, agentSpecs[1].id, "wire_transfer", scope, 48*time.Hour, scope.ChainID, nil)

	policyIDs := make([]string, 0, len(policies))
	for _, p := range policies {
		policyIDs = append(policyIDs, p.ID)
	}

	slog.Info("sandbox seeded", "customer_id", customerID, "workspace_id", workspaceID, "agents", len(seededAgents), "policies", len(policies), "audit_events", totalEvents, "pending_id", pending.ID)
	return &SandboxSeedResult{
		WorkspaceID: workspaceID,
		Agents:      seededAgents,
		Policies:    policyIDs,
		AuditEvents: totalEvents,
		PendingID:   pending.ID,
	}, nil
}

type demoEvent struct {
	event    audit.Event
	action   string
	amount   float64
	currency string
	result   string
	tags     []string
}

// pickDemoEvent returns a representative event from the customer's "last
// week" of synthetic traffic. Weights match the rough ratio you'd see on a
// healthy production agent fleet.
func pickDemoEvent(r *rand.Rand) demoEvent {
	roll := r.Intn(100)
	switch {
	case roll < 60: // 60% — successful actions
		return demoEvent{
			event:    audit.EventActionExecuted,
			action:   pickFrom(r, "process_document", "export_report", "execute_query", "send_email"),
			result:   "executed",
			tags:     []string{"demo"},
		}
	case roll < 80: // 20% — scanner blocks
		return demoEvent{
			event:    audit.EventBlocked,
			action:   "process_document",
			result:   "layer: injection, violations: detected",
			tags:     []string{"demo", "suspicious", "injection"},
		}
	case roll < 95: // 15% — policy denials (e.g. amount over threshold)
		return demoEvent{
			event:    audit.EventTokenDenied,
			action:   "wire_transfer",
			amount:   float64(15_000 + r.Intn(85_000)),
			currency: "USD",
			result:   "amount exceeds DENY threshold",
			tags:     []string{"demo", "policy_deny"},
		}
	default: // 5% — escalations to human
		return demoEvent{
			event:    audit.EventEscalated,
			action:   "wire_transfer",
			amount:   float64(1_500 + r.Intn(8_500)),
			currency: "USD",
			result:   "escalated to human review",
			tags:     []string{"demo", "human_required"},
		}
	}
}

func pickFrom(r *rand.Rand, options ...string) string {
	return options[r.Intn(len(options))]
}

// hash is a small djb2 so the rand seed is deterministic per-customer. Used
// only for cosmetics (which audit timestamps + which actions a customer's
// sandbox sees) — not cryptographically meaningful.
func hash(s string) uint32 {
	var h uint32 = 5381
	for i := 0; i < len(s); i++ {
		h = ((h << 5) + h) + uint32(s[i])
	}
	return h
}
