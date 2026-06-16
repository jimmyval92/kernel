//go:build integration

// A2A static topology (migration 000042): is_orchestrator + orchestrator_id
// round-trip through Register → ListByCustomer → Authenticate.
package proxy_test

import (
	"testing"

	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
)

func TestAgentTopology_RoundTrips(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	const cust = "topo-co"
	if err := e.built.CustomerStore.CreateCustomer(cust, "Topo Co", "", plan.TierEnterprise); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}

	// Orchestrator (is_orchestrator=true, no parent).
	orchKey, orchHash := identity.GenerateAPIKey(identity.KeyEnvProduction, cust, "orch")
	if err := e.built.AgentStore.Register(identity.Agent{
		ID: "topo-orch", Name: "Orchestrator", CustomerID: cust, WorkspaceID: cust + "-prod",
		KeyHash: orchHash, IsOrchestrator: true,
	}, cust); err != nil {
		t.Fatalf("register orchestrator: %v", err)
	}
	// Child (orchestrator_id → orchestrator, not an orchestrator itself).
	_, kycHash := identity.GenerateAPIKey(identity.KeyEnvProduction, cust, "kyc")
	if err := e.built.AgentStore.Register(identity.Agent{
		ID: "topo-kyc", Name: "KYC", CustomerID: cust, WorkspaceID: cust + "-prod",
		KeyHash: kycHash, OrchestratorID: "topo-orch",
	}, cust); err != nil {
		t.Fatalf("register child: %v", err)
	}
	// Standalone (both empty).
	_, soloHash := identity.GenerateAPIKey(identity.KeyEnvProduction, cust, "solo")
	if err := e.built.AgentStore.Register(identity.Agent{
		ID: "topo-solo", Name: "Solo", CustomerID: cust, WorkspaceID: cust + "-prod", KeyHash: soloHash,
	}, cust); err != nil {
		t.Fatalf("register solo: %v", err)
	}

	byID := map[string]identity.Agent{}
	for _, a := range e.built.AgentStore.ListByCustomer(cust) {
		byID[a.ID] = a
	}

	if o := byID["topo-orch"]; !o.IsOrchestrator || o.OrchestratorID != "" {
		t.Fatalf("orchestrator: is_orchestrator=%v orchestrator_id=%q, want true/empty", o.IsOrchestrator, o.OrchestratorID)
	}
	if c := byID["topo-kyc"]; c.IsOrchestrator || c.OrchestratorID != "topo-orch" {
		t.Fatalf("child: is_orchestrator=%v orchestrator_id=%q, want false/topo-orch", c.IsOrchestrator, c.OrchestratorID)
	}
	if s := byID["topo-solo"]; s.IsOrchestrator || s.OrchestratorID != "" {
		t.Fatalf("solo: is_orchestrator=%v orchestrator_id=%q, want false/empty", s.IsOrchestrator, s.OrchestratorID)
	}

	// Authenticate carries the topology onto the live agent (for action-time
	// scope checks).
	authed, err := e.built.AgentStore.Authenticate(orchKey)
	if err != nil {
		t.Fatalf("authenticate orchestrator: %v", err)
	}
	if !authed.IsOrchestrator {
		t.Fatal("authenticated orchestrator lost is_orchestrator")
	}
}
