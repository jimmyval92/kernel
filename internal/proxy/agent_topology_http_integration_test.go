//go:build integration

// Proves the FULL HTTP path carries A2A topology: POST /api/agents/register with
// is_orchestrator / orchestrator_id → GET /api/agents returns them in the JSON
// the dashboard reads. (The store-level round-trip is covered separately; this
// guards the handler threading + JSON serialization the registry UI depends on.)
package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/plan"
)

func TestAgentTopology_HTTPRoundTrip(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	const cust = "http-topo"
	if err := e.built.CustomerStore.CreateCustomer(cust, "HTTP Topo", "", plan.TierEnterprise); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}

	register := func(bodyJSON string) {
		req := httptest.NewRequest(http.MethodPost, "/api/agents/register", strings.NewReader(bodyJSON))
		req.Header.Set("Authorization", "Bearer "+mintJWT(t, cust))
		rec := httptest.NewRecorder()
		e.built.Handler.HandleRegisterAgent(rec, req)
		if rec.Code >= 400 {
			t.Fatalf("register status=%d body=%s (req=%s)", rec.Code, rec.Body.String(), bodyJSON)
		}
	}

	register(`{"id":"http-orch","name":"Orchestrator","is_orchestrator":true}`)
	register(`{"id":"http-kyc","name":"KYC","orchestrator_id":"http-orch"}`)

	// GET /api/agents (HandleListAgents reads the tenant from context).
	req := httptest.NewRequest(http.MethodGet, "/api/agents", nil)
	req = req.WithContext(context.WithValue(req.Context(), auth.CustomerIDKey, cust))
	rec := httptest.NewRecorder()
	e.built.Handler.HandleListAgents(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d", rec.Code)
	}

	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode agents list: %v (body=%s)", err, rec.Body.String())
	}
	byID := map[string]map[string]any{}
	for _, a := range list {
		if id, _ := a["id"].(string); id != "" {
			byID[id] = a
		}
	}

	// The exact fields the dashboard's AgentRegistry binds to.
	orch := byID["http-orch"]
	if orch == nil || orch["is_orchestrator"] != true {
		t.Fatalf("orchestrator JSON missing is_orchestrator=true: %+v", orch)
	}
	kyc := byID["http-kyc"]
	if kyc == nil || kyc["orchestrator_id"] != "http-orch" {
		t.Fatalf("child JSON missing orchestrator_id=http-orch: %+v", kyc)
	}
}
