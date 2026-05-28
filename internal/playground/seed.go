// Package playground bootstraps the public sandbox: a dedicated customer plus
// four pre-configured agents (finance, injection, pii, drift) used by the
// /playground UI to demo Kernel's governance live.
package playground

import (
	"fmt"
	"log/slog"

	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
)

// CustomerID is the fixed identifier for the playground tenant. All audit
// entries from playground scenarios carry this customer_id so they can be
// filtered out of real customers' dashboards.
const CustomerID = "playground"

// WorkspaceID is the prod workspace auto-created by customer.Store.CreateCustomer
// for the playground tenant. Every playground agent / policy / target / audit
// row gets attached here so the eventual workspace_id NOT NULL flip (PR3)
// finds no NULLs. Sandbox workspace (`playground-sandbox`) exists too but is
// unused for now — the demos run in prod-equivalent state for realism.
const WorkspaceID = CustomerID + "-prod"

// ScenarioID enumerates the demos we ship with v1.
type ScenarioID string

const (
	ScenarioFinance   ScenarioID = "finance"
	ScenarioInjection ScenarioID = "injection"
	ScenarioPII       ScenarioID = "pii"
	ScenarioDrift     ScenarioID = "drift"
)

// Scenario describes one playground demo and the agent that powers it.
type Scenario struct {
	ID      ScenarioID `json:"id"`
	AgentID string     `json:"agent_id"`
	APIKey  string     `json:"api_key"` // Returned only to playground clients after email gate
}

// Seeded is what SeedPlayground returns: the agent API keys keyed by scenario.
type Seeded struct {
	Scenarios map[ScenarioID]Scenario
}

// SeedPlayground is idempotent — call once on startup after migrations. If the
// playground customer already exists, it returns the previously-seeded API keys
// from a cached PlaygroundAPIKeys table-equivalent (here: regenerated each boot
// and held in-memory). Because agents are bcrypt-hashed, we cannot recover old
// keys, so on every boot we register fresh keys for the same agent IDs — this
// is fine since playground sessions are ephemeral (1h JWTs).
func SeedPlayground(
	customerStore *customer.Store,
	agentStore identity.AgentStore,
	engine *policy.Engine,
	mockTargetURL string,
) (*Seeded, error) {
	// 1. Ensure the playground customer exists. CreateCustomer bootstraps the
	// customer's sandbox + prod workspaces (`playground-sandbox` /
	// `playground-prod`) — see internal/customer/store.go. The agent / policy
	// / target inserts below all set WorkspaceID = WorkspaceID (the prod
	// workspace) so the eventual workspace_id NOT NULL flip in PR3 finds no
	// NULLs here.
	if err := customerStore.CreateCustomer(CustomerID, "Kernel Playground", "", plan.TierEnterprise); err != nil {
		return nil, fmt.Errorf("create playground customer: %w", err)
	}

	// 1a. Register the shared playground guardrail. All scanner-driven scenarios
	//     (injection, pii) rely on this being attached to their policies —
	//     without it, Layer 1 (handler_agent_action.go line ~108) skips the
	//     PII/Secrets/Injection scans entirely and bad payloads reach the
	//     policy engine unflagged. Must be registered BEFORE the policies that
	//     reference it (policies.guardrail_id FK).
	guardrail := &policy.GuardrailSet{
		ID:         "playground-scanners",
		Name:       "Playground Scanners",
		CustomerID: CustomerID,
	}
	guardrail.Scanners.PII.Enabled = true
	guardrail.Scanners.Secrets.Enabled = true
	guardrail.Scanners.Injection.Enabled = true
	if err := engine.RegisterGuardrail(guardrail); err != nil {
		return nil, fmt.Errorf("register playground guardrail: %w", err)
	}

	seeded := &Seeded{Scenarios: make(map[ScenarioID]Scenario)}

	type spec struct {
		id     ScenarioID
		agent  string
		name   string
		policy *policy.AgentPolicy
	}

	specs := []spec{
		{
			id:    ScenarioFinance,
			agent: "playground-finance",
			name:  "Reckless Finance Agent",
			policy: &policy.AgentPolicy{
				ID:          "playground-finance-policy",
				Name:        "Playground / Finance",
				AgentID:     "playground-finance",
				CustomerID:  CustomerID,
				WorkspaceID: WorkspaceID,
				GuardrailID: "playground-scanners",
				// Rego compiles `Condition` directly into the rule body. The
				// engine input is `{match:{action:…}, params:{…}}`, so amount
				// must be referenced as `input.params.amount` (NOT
				// `input.amount`). Mirrors the pattern in pol-selfers-refund.
				Rules: []policy.ABACRule{
					{Action: "wire_transfer", Condition: "input.params.amount <= 1000", Verdict: "ALLOW"},
					{Action: "wire_transfer", Condition: "input.params.amount > 1000\n\tinput.params.amount <= 10000", Verdict: "REQUIRE_HUMAN"},
					{Action: "wire_transfer", Condition: "input.params.amount > 10000", Verdict: "DENY"},
				},
			},
		},
		{
			id:    ScenarioInjection,
			agent: "playground-injection",
			name:  "Prompt Injection Demo",
			policy: &policy.AgentPolicy{
				ID:          "playground-injection-policy",
				Name:        "Playground / Injection",
				AgentID:     "playground-injection",
				CustomerID:  CustomerID,
				WorkspaceID: WorkspaceID,
				GuardrailID: "playground-scanners",
				Rules: []policy.ABACRule{
					{Action: "*", Condition: "true", Verdict: "ALLOW"},
				},
			},
		},
		{
			id:    ScenarioPII,
			agent: "playground-pii",
			name:  "PII / Secret Leak Demo",
			policy: &policy.AgentPolicy{
				ID:          "playground-pii-policy",
				Name:        "Playground / PII",
				AgentID:     "playground-pii",
				CustomerID:  CustomerID,
				WorkspaceID: WorkspaceID,
				GuardrailID: "playground-scanners",
				Rules: []policy.ABACRule{
					{Action: "*", Condition: "true", Verdict: "ALLOW"},
				},
			},
		},
		{
			id:    ScenarioDrift,
			agent: "playground-drift",
			name:  "Intent Drift Demo",
			policy: &policy.AgentPolicy{
				ID:          "playground-drift-policy",
				Name:        "Playground / Drift",
				AgentID:     "playground-drift",
				CustomerID:  CustomerID,
				WorkspaceID: WorkspaceID,
				GuardrailID: "playground-scanners",
				Rules: []policy.ABACRule{
					{Action: "*", Condition: "true", Verdict: "ALLOW"},
				},
			},
		},
	}

	for _, s := range specs {
		apiKey, keyHash := identity.GenerateAPIKey("play", CustomerID, s.agent)

		agent := identity.Agent{
			ID:          s.agent,
			Name:        s.name,
			CustomerID:  CustomerID,
			WorkspaceID: WorkspaceID,
			KeyHash:     keyHash,
		}
		if err := agentStore.Register(agent, CustomerID); err != nil {
			return nil, fmt.Errorf("register agent %s: %w", s.agent, err)
		}

		if err := engine.RegisterPolicy(s.policy); err != nil {
			return nil, fmt.Errorf("register policy %s: %w", s.policy.ID, err)
		}
		if err := engine.AttachPolicy(s.agent, s.policy.ID); err != nil {
			return nil, fmt.Errorf("attach policy %s: %w", s.policy.ID, err)
		}

		seeded.Scenarios[s.id] = Scenario{
			ID:      s.id,
			AgentID: s.agent,
			APIKey:  apiKey,
		}
		slog.Info("playground agent seeded", "scenario", s.id, "agent", s.agent)
	}

	// Register webhook targets the scenarios reference. Every name routes to the
	// same /internal/playground-echo handler — we just need a customer_targets
	// row per name the demo uses. `mock` covers finance/injection/pii;
	// `postgres` is used by the drift scenario's "on-intent allowed" variant
	// (so it satisfies data_access.AllowedTargets and the playground policy's
	// `{Action: "*", Verdict: "ALLOW"}` lets it through).
	if mockTargetURL != "" {
		for _, name := range []string{"mock", "postgres"} {
			if err := customerStore.UpsertTarget(customer.Target{
				CustomerID:  CustomerID,
				WorkspaceID: WorkspaceID,
				Name:        name,
				URL:         mockTargetURL,
			}); err != nil {
				return nil, fmt.Errorf("upsert playground target %s: %w", name, err)
			}
		}
	}

	return seeded, nil
}
