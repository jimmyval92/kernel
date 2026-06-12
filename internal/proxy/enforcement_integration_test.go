//go:build integration

// HTTP-level integration tests for the plan-enforcement points wired in B6.
// Counter-level correctness (period rollover, atomic increment, etc.) lives
// in internal/plan/counter_integration_test.go — this file exercises the
// shape of the error envelope that customers' SDKs will catch on, and
// verifies the handler wiring per pricing spec §2.8 acceptance criteria.
//
//	Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//	          go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"

	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/proxy"
)

// envTest brings up a clean Postgres + handler stack and returns helpers for
// the tests. Each top-level test calls this so they don't share state.
type envTest struct {
	db       *sql.DB
	built    *proxy.Built
	mockSrv  *httptest.Server
	proxySrv *httptest.Server
}

func (e *envTest) close() {
	e.proxySrv.Close()
	e.mockSrv.Close()
	e.db.Close()
}

func setupEnv(t *testing.T) *envTest {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	db, err := database.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}
	if _, err := db.Exec(`TRUNCATE audit_events, pending_approvals, agent_ledger, policies, guardrails, control_groups, customer_targets, agents, users, playground_signups, workspaces, customers RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true}`))
	}))

	built, err := proxy.BuildProxyHandler(db, &policy.VaultConfig{}, proxy.BuildOpts{SkipApprovalWorker: true})
	if err != nil {
		mockSrv.Close()
		t.Fatalf("BuildProxyHandler: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/agent-action", built.Handler.HandleAgentAction)
	mux.HandleFunc("/v1/execute", built.Handler.HandleExecution) // GOV-V-01 egress reconciler
	proxySrv := httptest.NewServer(mux)

	return &envTest{db: db, built: built, mockSrv: mockSrv, proxySrv: proxySrv}
}

// seedCustomerWithAgent creates a customer at the given tier, a prod workspace
// (autocreated by CreateCustomer), and a single agent attached to that
// workspace with a policy that always allows. Returns the agent's API key.
func (e *envTest) seedCustomerWithAgent(t *testing.T, customerID string, tier plan.PlanTier) string {
	t.Helper()
	if err := e.built.CustomerStore.CreateCustomer(customerID, "Test "+customerID, "", tier); err != nil {
		t.Fatalf("CreateCustomer: %v", err)
	}

	workspaceID := customerID + "-prod"

	apiKey, keyHash := identity.GenerateAPIKey(identity.KeyEnvProduction, customerID, "bot")
	agent := identity.Agent{
		ID:          customerID + "-bot",
		Name:        "Test Bot",
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		KeyHash:     keyHash,
	}
	if err := e.built.AgentStore.Register(agent, customerID); err != nil {
		t.Fatalf("Register agent: %v", err)
	}

	// Always-allow policy attached to the test agent.
	pol := &policy.AgentPolicy{
		ID:          customerID + "-policy",
		Name:        "Test Policy",
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		AgentID:     agent.ID,
		Rules:       []policy.ABACRule{{Action: "*", Condition: "true", Verdict: "ALLOW"}},
	}
	if err := e.built.Engine.RegisterPolicy(pol); err != nil {
		t.Fatalf("RegisterPolicy: %v", err)
	}
	if err := e.built.Engine.AttachPolicy(agent.ID, pol.ID); err != nil {
		t.Fatalf("AttachPolicy: %v", err)
	}

	// Register `postgres` as the target name — matches intent.Taxonomy["data_access"].AllowedTargets
	// so the test uses action=execute_query + target=postgres + intent=data_access
	// without tripping the intent-drift detector. The actual webhook URL points
	// at our test mock server (postgres is just a name here).
	if err := e.built.CustomerStore.UpsertTarget(customer.Target{
		CustomerID:  customerID,
		WorkspaceID: workspaceID,
		Name:        "postgres",
		URL:         e.mockSrv.URL,
	}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}

	return apiKey
}

// setActionsUsed pokes the workspace counter to a specific value so the test
// doesn't have to fire thousands of requests to reach a boundary.
func (e *envTest) setActionsUsed(t *testing.T, workspaceID string, used int) {
	t.Helper()
	_, err := e.db.Exec(`UPDATE workspaces SET actions_used_this_period = $1, actions_period_started_at = date_trunc('month', NOW()) WHERE id = $2`, used, workspaceID)
	if err != nil {
		t.Fatalf("setActionsUsed: %v", err)
	}
	var n int64
	e.db.QueryRow(`SELECT 1 FROM workspaces WHERE id = $1`, workspaceID).Scan(&n)
	if n == 0 {
		t.Fatalf("workspace %q not found after setActionsUsed", workspaceID)
	}
}

func (e *envTest) postAgentAction(t *testing.T, apiKey, intent, action, target string, params map[string]interface{}) (int, http.Header, map[string]interface{}) {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"action": action, "target": target, "params": params})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, e.proxySrv.URL+"/v1/agent-action", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Session-Intent", intent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var b map[string]interface{}
	json.Unmarshal(raw, &b)
	return resp.StatusCode, resp.Header, b
}

// TestSandboxActionCap_DeniesWithStructuredEnvelope — spec §2.8 row 1.
// At cap, last action allowed; next action 402 with plan_ceiling_hit (Sandbox
// has cap == ceiling, so the ceiling code fires).
func TestSandboxActionCap_DeniesWithStructuredEnvelope(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "sandbox-actioncap", plan.TierSandbox)

	// Park the counter just under the cap. Sandbox cap = 5000.
	e.setActionsUsed(t, "sandbox-actioncap-prod", 4_999)

	// 5000th: ALLOWED
	status, _, _ := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status >= 400 {
		t.Fatalf("5000th action: status=%d, want <400 (this is the cap, not the wall)", status)
	}

	// 5001st: DENIED with structured envelope
	status, _, body := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status != 402 {
		t.Fatalf("5001st action: status=%d, want 402 (Payment Required)", status)
	}
	errBlock, ok := body["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("response body missing structured `error` block: %+v", body)
	}
	if errBlock["code"] != "plan_ceiling_hit" {
		t.Errorf("error.code = %v, want plan_ceiling_hit (Sandbox has cap == ceiling)", errBlock["code"])
	}
	if errBlock["tier"] != "Sandbox" {
		t.Errorf("error.tier = %v, want Sandbox", errBlock["tier"])
	}
}

// TestProOverage_AllowedWithMeteredTag — spec §2.8 row TestProOverage.
// Pro between cap (50k) and ceiling (150k): action allowed, audit entry
// carries metered_overage tag.
func TestProOverage_AllowedWithMeteredTag(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "pro-overage", plan.TierPro)

	// Park counter just past the cap.
	e.setActionsUsed(t, "pro-overage-prod", 60_000)

	status, _, _ := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status >= 400 {
		t.Fatalf("Pro overage: status=%d, want <400 (overage allows up to ceiling)", status)
	}

	// Confirm the audit entry carries metered_overage tag.
	var tagsJson []byte
	err := e.db.QueryRow(`SELECT tags FROM audit_events WHERE customer_id = 'pro-overage' AND event = 'action_executed' ORDER BY created_at DESC LIMIT 1`).Scan(&tagsJson)
	if err != nil {
		t.Fatalf("read latest action_executed audit: %v", err)
	}
	var tags []string
	json.Unmarshal(tagsJson, &tags)
	hasOverage := false
	for _, tg := range tags {
		if tg == "metered_overage" {
			hasOverage = true
			break
		}
	}
	if !hasOverage {
		t.Errorf("audit tags = %v, expected to include 'metered_overage' (billing depends on this)", tags)
	}
}

// TestProSoftWarning_EmitsWarningHeader — spec §2.8 TestProSoftWarning.
// Crossing 100k threshold returns 200 + RFC 7234 Warning header.
func TestProSoftWarning_EmitsWarningHeader(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "pro-soft", plan.TierPro)

	e.setActionsUsed(t, "pro-soft-prod", 99_999)

	status, hdr, _ := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status >= 400 {
		t.Fatalf("100k crossing: status=%d, want <400", status)
	}
	warning := hdr.Get("Warning")
	if warning == "" {
		t.Fatal("Warning header missing — SDK callback won't fire")
	}
	if !strings.Contains(warning, "299 kernel") {
		t.Errorf("Warning header = %q, want RFC 7234 `299 kernel \"...\"` prefix", warning)
	}

	// Confirm the audit entry exists exactly once for the soft warning
	// (re-firing on subsequent requests in the same period would be spammy).
	var count int
	e.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE customer_id = 'pro-soft' AND event = 'plan_soft_warning'`).Scan(&count)
	if count != 1 {
		t.Errorf("plan_soft_warning audit count = %d, want 1", count)
	}

	// Second request must NOT emit another warning header.
	status, hdr2, _ := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status >= 400 {
		t.Fatalf("second request unexpected status: %d", status)
	}
	if hdr2.Get("Warning") != "" {
		t.Error("Warning header re-fired on second request — must fire exactly once per period")
	}
}

// TestProHardCeiling_DeniesWithCeilingCode — spec §2.8 TestProHardCeiling.
// At the ceiling, request denied with plan_ceiling_hit (vs plan_limit_exceeded
// for the cap). Distinguishing matters: Enterprise upsell vs Pro upsell.
func TestProHardCeiling_DeniesWithCeilingCode(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "pro-ceil", plan.TierPro)

	e.setActionsUsed(t, "pro-ceil-prod", 149_999)

	// 150,000th: allowed (this is the ceiling, not the wall)
	status, _, _ := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status >= 400 {
		t.Fatalf("150000th: status=%d, want <400", status)
	}

	// 150,001st: ceiling hit
	status, _, body := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status != 402 {
		t.Fatalf("150001st: status=%d, want 402", status)
	}
	errBlock, _ := body["error"].(map[string]interface{})
	if errBlock["code"] != "plan_ceiling_hit" {
		t.Errorf("error.code = %v, want plan_ceiling_hit (Enterprise upsell signal)", errBlock["code"])
	}
	if errBlock["cap"].(float64) != 150_000 {
		t.Errorf("error.cap = %v, want 150000", errBlock["cap"])
	}
	if errBlock["upgrade_url"] == nil || !strings.Contains(errBlock["upgrade_url"].(string), "enterprise") {
		t.Errorf("error.upgrade_url should mention enterprise: %v", errBlock["upgrade_url"])
	}
}

// TestEnterpriseUnlimited_NoDenial — spec §2.8 TestEnterpriseUnlimited.
// Enterprise has ceiling = -1 (unlimited). 1M+ actions all pass.
func TestEnterpriseUnlimited_NoDenial(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	apiKey := e.seedCustomerWithAgent(t, "ent", plan.TierEnterprise)

	e.setActionsUsed(t, "ent-prod", 999_999)

	status, _, _ := e.postAgentAction(t, apiKey, "data_access", "execute_query", "postgres", map[string]interface{}{"sql": "SELECT 1"})
	if status >= 400 {
		t.Fatalf("Enterprise unlimited: status=%d, want <400 — Enterprise must never deny on action quota", status)
	}
}

// silence unused-import warning when this file is built standalone
var _ = bcrypt.MinCost
var _ = fmt.Sprintf
