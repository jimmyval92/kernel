package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/webhook"
)

// HandleSetAgentLifecycle handles POST /api/agents/{id}/block — the operator's
// flag/block controls (A2A lifecycle). JWT-authenticated and tenant-scoped: the
// agent must belong to the caller's customer (404 otherwise, no existence leak).
// Body: {"blocked": bool, "flagged": bool} — both optional pointers, so a caller
// can set either independently. Blocking revokes authorization at the proxy
// gate; unflagging clears the auto-set scope-violation annotation after review.
func (h *ProxyHandler) HandleSetAgentLifecycle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	customerID := claims.CustomerID

	// /api/agents/{id}/block → {id}
	path := strings.TrimPrefix(r.URL.Path, "/api/agents/")
	agentID := strings.TrimSuffix(path, "/block")
	if agentID == "" || strings.Contains(agentID, "/") {
		http.Error(w, "Invalid agent id", http.StatusBadRequest)
		return
	}
	if !h.AgentStore.AgentBelongsTo(agentID, customerID) {
		http.Error(w, "Not found", http.StatusNotFound) // no cross-tenant existence leak
		return
	}

	var body struct {
		Blocked *bool `json:"blocked"`
		Flagged *bool `json:"flagged"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if body.Blocked != nil {
		if err := h.AgentStore.SetBlocked(agentID, *body.Blocked); err != nil {
			http.Error(w, "Failed to update agent", http.StatusInternalServerError)
			return
		}
		verb := "unblocked"
		if *body.Blocked {
			verb = "blocked"
		}
		audit.Log(audit.AuditEntry{
			Event: audit.EventAgentBlocked, AgentID: agentID, CustomerID: customerID,
			DecisionSource: "manual", Approver: claims.Email,
			Result: "agent " + verb + " by operator", Tags: []string{"lifecycle", verb},
		})
	}
	if body.Flagged != nil {
		reason := ""
		if *body.Flagged {
			reason = "manually flagged by operator"
		}
		if err := h.AgentStore.SetFlag(agentID, reason, *body.Flagged); err != nil {
			http.Error(w, "Failed to update agent", http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"id": agentID, "blocked": body.Blocked, "flagged": body.Flagged})
}

func (h *ProxyHandler) HandleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// #19 — agent registration must be authenticated and scoped to the JWT's
	// customer. Previously customer_id came from an unauthenticated
	// X-Customer-ID header, letting anyone register agents under any customer.
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	customerID := claims.CustomerID
	if customerID == "" {
		http.Error(w, "authenticated token has no customer scope", http.StatusForbidden)
		return
	}

	var req RegistrationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.ID == "" || req.Name == "" {
		http.Error(w, "Missing agent ID or Name", http.StatusBadRequest)
		return
	}

	cust, err := h.CustomerStore.GetCustomer(customerID)
	if err != nil {
		http.Error(w, "Customer not found: "+customerID+". Register your business first via /api/customers/register", http.StatusNotFound)
		return
	}

	usage, err := h.CustomerStore.GetUsage(customerID)
	if err != nil {
		http.Error(w, "Failed to retrieve usage stats", http.StatusInternalServerError)
		return
	}

	// 1. Plan Enforcement: Check Agent Count (count limit → 403 per spec §2.3).
	limits := h.PlanManager.LimitsFor(cust.PlanTier)
	if limits.MaxAgents > 0 && usage.AgentCount >= limits.MaxAgents {
		audit.Log(audit.AuditEntry{
			Event: audit.EventPlanLimitExceeded, AgentID: req.ID, CustomerID: customerID,
			Result: fmt.Sprintf("agent count cap hit: %d/%d on %s tier", usage.AgentCount, limits.MaxAgents, cust.PlanTier),
			Tags:   []string{"plan_limit", "agents", string(cust.PlanTier)},
		})
		WritePlanCountLimit(w, LimitAgents, cust.PlanTier, usage.AgentCount, limits.MaxAgents)
		return
	}

	// 2. Plan Enforcement: Check Policy Complexity (per-agent + total caps).
	if req.Policy != nil {
		if limits.MaxPoliciesPerAgent > 0 && len(req.Policy.Rules) > limits.MaxPoliciesPerAgent {
			audit.Log(audit.AuditEntry{
				Event: audit.EventPlanLimitExceeded, AgentID: req.ID, CustomerID: customerID,
				Result: fmt.Sprintf("per-agent policy rule cap hit: %d > %d on %s tier", len(req.Policy.Rules), limits.MaxPoliciesPerAgent, cust.PlanTier),
				Tags:   []string{"plan_limit", "policies", string(cust.PlanTier)},
			})
			WritePlanCountLimit(w, LimitPolicies, cust.PlanTier, len(req.Policy.Rules), limits.MaxPoliciesPerAgent)
			return
		}
		if limits.MaxPoliciesTotal > 0 && usage.PolicyCount >= limits.MaxPoliciesTotal {
			audit.Log(audit.AuditEntry{
				Event: audit.EventPlanLimitExceeded, AgentID: req.ID, CustomerID: customerID,
				Result: fmt.Sprintf("total policy cap hit: %d/%d on %s tier", usage.PolicyCount, limits.MaxPoliciesTotal, cust.PlanTier),
				Tags:   []string{"plan_limit", "policies", string(cust.PlanTier)},
			})
			WritePlanCountLimit(w, LimitPolicies, cust.PlanTier, usage.PolicyCount, limits.MaxPoliciesTotal)
			return
		}
	}

	// 3. Resolve workspace context. X-Workspace-Kind selects sandbox vs prod;
	// defaults to "prod" — the safe default for the legacy /api/agents/register
	// caller that has no workspace concept yet. The key prefix and the agent's
	// stored workspace_id stay in lock-step via KeyEnvForWorkspaceKind.
	workspaceKind := r.Header.Get("X-Workspace-Kind")
	if workspaceKind == "" {
		workspaceKind = "prod"
	}
	if workspaceKind != "sandbox" && workspaceKind != "prod" {
		http.Error(w, "Invalid X-Workspace-Kind (must be 'sandbox' or 'prod')", http.StatusBadRequest)
		return
	}
	workspaceID := h.CustomerStore.WorkspaceID(customerID, workspaceKind)

	// 4. Generate API Key with workspace-matched prefix
	apiKey, keyHash := identity.GenerateAPIKey(identity.KeyEnvForWorkspaceKind(workspaceKind), customerID, req.ID)

	// 5. Register Agent
	// Sprint 03 §6 — scopes default to {full_access} when the caller omits
	// the field (back-compat). Passing scopes=["audit:read"] mints a
	// SIEM-only credential; the API key still authenticates as an agent,
	// but the scope check on /v1/agent-action denies write surfaces.
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = []string{identity.ScopeFullAccess}
	}
	newAgent := identity.Agent{
		ID:             req.ID,
		Name:           req.Name,
		WorkspaceID:    workspaceID,
		KeyHash:        keyHash,
		Scopes:         scopes,
		IsOrchestrator: req.IsOrchestrator,
		OrchestratorID: req.OrchestratorID,
	}
	if err := h.AgentStore.Register(newAgent, customerID); err != nil {
		http.Error(w, "Failed to register agent: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// 4b. Audit the registration
	audit.Log(audit.AuditEntry{
		Event:      audit.EventAgentCreated,
		AgentID:    req.ID,
		CustomerID: customerID,
		Result:     fmt.Sprintf("Agent '%s' registered for customer '%s'", req.Name, customerID),
		Tags:       []string{"config_change", "registration"},
	})

	// 5. Hot-load Policy if provided
	if req.Policy != nil {
		// Plan enforcement: feature gate encryption. With pricing spec §1.2
		// change 1 Sandbox now supports envelope encryption — only unknown
		// tiers (which LimitsFor fails-closed to Sandbox) would land here today.
		if req.Policy.EncryptionEnabled {
			if allowed, required := h.PlanManager.Allows(cust.PlanTier, plan.FeatureEncryption); !allowed {
				audit.Log(audit.AuditEntry{
					Event: audit.EventFeatureNotInTier, AgentID: req.ID, CustomerID: customerID,
					Result: fmt.Sprintf("encryption requested on %s tier; requires %s", cust.PlanTier, required),
					Tags:   []string{"feature_gate", "encryption", string(cust.PlanTier)},
				})
				WriteFeatureNotInTier(w, plan.FeatureEncryption, cust.PlanTier, required)
				return
			}
		}
		req.Policy.ID = req.ID // Using agent ID as policy ID for initial auto-generated policy
		req.Policy.Name = req.Name + " Default Policy"
		req.Policy.CustomerID = customerID
		req.Policy.WorkspaceID = workspaceID
		req.Policy.AgentID = req.ID
		if err := h.Engine.RegisterPolicy(req.Policy); err != nil {
			http.Error(w, "Failed to register policy: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if err := h.Engine.AttachPolicy(req.ID, req.Policy.ID); err != nil {
			http.Error(w, "Failed to attach policy: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Audit the policy attachment
		audit.Log(audit.AuditEntry{
			Event:      audit.EventPolicyAttached,
			AgentID:    req.ID,
			CustomerID: customerID,
			Result:     fmt.Sprintf("Initial policy attached during registration with %d rules", len(req.Policy.Rules)),
			Tags:       []string{"config_change", "policy"},
		})
	}

	// Sprint 03 §4 — emit agent.registered.
	h.emitWebhook(r.Context(), customerID, webhook.EventAgentRegistered, map[string]interface{}{
		"customer_id":    customerID,
		"agent_id":       req.ID,
		"agent_name":     req.Name,
		"workspace_kind": workspaceKind,
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":   "registered",
		"api_key":  apiKey,
		"agent_id": req.ID,
		"customer": cust.Name,
		"plan":     cust.PlanTier,
		"scopes":   scopes,
	})
}

func (h *ProxyHandler) HandleAttachPolicy(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}

	// Extract agent ID from URL /api/agents/{id}/policies
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 {
		http.Error(w, "Invalid agent ID", http.StatusBadRequest)
		return
	}
	agentID := parts[3]

	var input struct {
		PolicyIDs []string `json:"policy_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	for _, pid := range input.PolicyIDs {
		if err := h.Engine.AttachPolicy(agentID, pid); err != nil {
			http.Error(w, "Failed to attach policy "+pid+": "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	// Audit the change
	audit.Log(audit.AuditEntry{
		Event:      audit.EventPolicyAttached,
		AgentID:    agentID,
		CustomerID: claims.CustomerID,
		Result:     fmt.Sprintf("Attached %d policies to agent", len(input.PolicyIDs)),
		Tags:       []string{"config_change", "policy_attach"},
	})

	// Sprint 03 §4 — emit policy.attached.
	h.emitWebhook(r.Context(), claims.CustomerID, webhook.EventPolicyAttached, map[string]interface{}{
		"customer_id": claims.CustomerID,
		"agent_id":    agentID,
		"policy_ids":  input.PolicyIDs,
		"attached_by": claims.Email,
	})

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "policies_attached"})
}

func (h *ProxyHandler) HandleUpdateGovernance(w http.ResponseWriter, r *http.Request) {
	// Extract agent ID from URL /api/agents/{id}/governance
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 {
		http.Error(w, "Invalid agent ID", http.StatusBadRequest)
		return
	}
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return
	}
	agentID := parts[3]

	// Tenant isolation (cross-tenant authz, same family as the #18/#19 fixes):
	// the agent ID comes from the URL but GetPoliciesForAgent is keyed on
	// agentID alone, NOT customer-scoped — so without this check Customer A
	// could load and overwrite Customer B's policy (disable B's scanners,
	// reassign ownership). Verify ownership BEFORE any policy read/mutation.
	// 404 (not 403) so a cross-tenant caller can't confirm the agent exists.
	if !h.AgentStore.AgentBelongsTo(agentID, claims.CustomerID) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	var updates struct {
		GuardrailID string `json:"guardrail_id"`
		ControlID   string `json:"control_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		http.Error(w, "Invalid governance JSON", http.StatusBadRequest)
		return
	}

	// Plan enforcement: if attaching a control group with budget caps, check tier allows it
	if updates.ControlID != "" {
		cg := h.Engine.GetControlGroup(updates.ControlID)
		if cg != nil && cg.Budget.MaxAmount > 0 {
			cust, err := h.CustomerStore.GetCustomer(claims.CustomerID)
			if err != nil {
				http.Error(w, "Failed to retrieve customer", http.StatusInternalServerError)
				return
			}
			if !h.PlanManager.IsControlGroupUnlocked("budget", cust.PlanTier) {
				http.Error(w, "Plan Limit: Budget caps are not available on your current plan. Upgrade to Pro.", http.StatusForbidden)
				return
			}
		}
	}

	// Get current policies to update the first one
	pols := h.Engine.GetPoliciesForAgent(agentID)
	var pol *policy.AgentPolicy
	if len(pols) == 0 {
		pol = &policy.AgentPolicy{ID: agentID, Name: "Default Policy", CustomerID: claims.CustomerID}
		h.Engine.RegisterPolicy(pol)
		h.Engine.AttachPolicy(agentID, pol.ID)
	} else {
		pol = pols[0]
	}

	pol.GuardrailID = updates.GuardrailID
	pol.ControlID = updates.ControlID
	if err := h.Engine.RegisterPolicy(pol); err != nil {
		http.Error(w, "Failed to update governance policy: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Audit the changes
	audit.Log(audit.AuditEntry{
		Event:   audit.EventGuardrailUpdate,
		AgentID: agentID,
		Result:  "Security guardrails and control groups updated",
		Tags:    []string{"config_change", "governance_update"},
	})

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "governance_updated"})
}

func (h *ProxyHandler) HandleCreateGuardrail(w http.ResponseWriter, r *http.Request) {
	var gr policy.GuardrailSet
	if err := json.NewDecoder(r.Body).Decode(&gr); err != nil {
		http.Error(w, "Invalid guardrail JSON", http.StatusBadRequest)
		return
	}

	if err := h.Engine.RegisterGuardrail(&gr); err != nil {
		http.Error(w, "Failed to register guardrail: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"status": "created", "id": gr.ID})
}

func (h *ProxyHandler) HandleCreateControlGroup(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)

	var cg policy.ControlGroup
	if err := json.NewDecoder(r.Body).Decode(&cg); err != nil {
		http.Error(w, "Invalid control group JSON", http.StatusBadRequest)
		return
	}

	// Plan enforcement: budget caps are a Pro+ feature (spec §2.3). A control
	// group can still ship without a budget block on Sandbox; only the
	// presence of a budget configuration triggers the gate.
	hasBudget := cg.Budget.MaxAmount > 0 || cg.Budget.Currency != "" || cg.Budget.Period != ""
	if hasBudget && customerID != "" {
		if cust, custErr := h.CustomerStore.GetCustomer(customerID); custErr == nil {
			if allowed, required := h.PlanManager.Allows(cust.PlanTier, plan.FeatureBudgetCaps); !allowed {
				audit.Log(audit.AuditEntry{
					Event: audit.EventFeatureNotInTier, CustomerID: customerID,
					Result: fmt.Sprintf("budget caps requested on %s tier; requires %s", cust.PlanTier, required),
					Tags:   []string{"feature_gate", "budget_caps", string(cust.PlanTier)},
				})
				WriteFeatureNotInTier(w, plan.FeatureBudgetCaps, cust.PlanTier, required)
				return
			}
		}
	}

	if err := h.Engine.RegisterControlGroup(&cg); err != nil {
		http.Error(w, "Failed to register control group: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"status": "created", "id": cg.ID})
}

// HandleListAgents returns all agents for the authenticated customer, enriched with their attached policies
func (h *ProxyHandler) HandleListAgents(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodPost {
		var input struct {
			ID             string   `json:"id"`
			Name           string   `json:"name"`
			AllowedActions []string `json:"allowed_actions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// #19 — customer_id comes ONLY from the authenticated JWT (set in
		// context by auth.AuthMiddleware). A client-supplied X-Customer-ID
		// header must NEVER widen scope: honoring it let an authenticated
		// tenant create agents under any other customer's account.
		if customerID == "" {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}

		// Workspace-aware: default to prod for backwards compat. Pass
		// X-Workspace-Kind: sandbox to mint a sandbox-namespaced key (ok_sand_…).
		workspaceKind := r.Header.Get("X-Workspace-Kind")
		if workspaceKind == "" {
			workspaceKind = "prod"
		}
		if workspaceKind != "sandbox" && workspaceKind != "prod" {
			http.Error(w, "Invalid X-Workspace-Kind (must be 'sandbox' or 'prod')", http.StatusBadRequest)
			return
		}
		workspaceID := h.CustomerStore.WorkspaceID(customerID, workspaceKind)

		apiKey, hash := identity.GenerateAPIKey(identity.KeyEnvForWorkspaceKind(workspaceKind), customerID, input.ID)

		agent := identity.Agent{
			ID:             input.ID,
			Name:           input.Name,
			WorkspaceID:    workspaceID,
			AllowedActions: input.AllowedActions,
			KeyHash:        hash,
		}

		h.AgentStore.Register(agent, customerID)

		json.NewEncoder(w).Encode(map[string]interface{}{
			"agent":   agent,
			"api_key": apiKey,
			"notice":  "Agent registered. Attach a policy via POST /api/agents/" + input.ID + "/policies before executing actions.",
		})
		return
	}

	// GET — return only this customer's agents with their attached policies.
	// Workspace filter: if the client passes X-Workspace-Kind (sandbox|prod),
	// return only agents in that workspace. Header absent → return all
	// (back-compat with pre-2026-05-27 callers that don't know about
	// workspaces). The dashboard's apiFetch wrapper attaches the header
	// automatically from the user's selected workspace; SDK callers and
	// curl users get the unfiltered view by default.
	agents := h.AgentStore.ListByCustomer(customerID)
	if agents == nil {
		agents = []identity.Agent{}
	}
	if kind := r.Header.Get("X-Workspace-Kind"); kind == "sandbox" || kind == "prod" {
		wantWS := h.CustomerStore.WorkspaceID(customerID, kind)
		filtered := make([]identity.Agent, 0, len(agents))
		for _, a := range agents {
			if a.WorkspaceID == wantWS {
				filtered = append(filtered, a)
			}
		}
		agents = filtered
	}

	type AgentWithPolicies struct {
		identity.Agent
		Policies []*policy.AgentPolicy `json:"policies"`
	}

	// Initialise as empty slice (not nil) so the JSON encoder emits `[]`
	// instead of `null` when there are no matching agents. Clients
	// (dashboard, SDK callers) shouldn't have to defensively coerce null →
	// empty array; the contract is "always a JSON array."
	enriched := make([]AgentWithPolicies, 0, len(agents))
	for _, a := range agents {
		pols, _ := h.PolicyStore.ListPoliciesForAgent(a.ID)
		if pols == nil {
			pols = []*policy.AgentPolicy{}
		}
		enriched = append(enriched, AgentWithPolicies{
			Agent:    a,
			Policies: pols,
		})
	}
	json.NewEncoder(w).Encode(enriched)
}

// HandleListPolicies handles GET/POST /api/policies for the authenticated customer
func (h *ProxyHandler) HandleListPolicies(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodPost {
		if customerID == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		var p policy.AgentPolicy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "Invalid policy JSON", http.StatusBadRequest)
			return
		}
		// Customer + workspace come from authentication, not the body. Prevents a
		// body-trust cross-tenant hole (same family as fix #19). SavePolicy's
		// ON CONFLICT WHERE same-customer guard (fix #20) is the defense-in-depth.
		p.CustomerID = customerID
		workspaceKind := r.Header.Get("X-Workspace-Kind")
		if workspaceKind != "sandbox" && workspaceKind != "prod" {
			workspaceKind = "prod"
		}
		p.WorkspaceID = h.CustomerStore.WorkspaceID(customerID, workspaceKind)

		// Plan enforcement: block encryption on tiers that don't support it
		if p.EncryptionEnabled {
			cust, err := h.CustomerStore.GetCustomer(customerID)
			if err != nil {
				http.Error(w, "Failed to retrieve customer", http.StatusInternalServerError)
				return
			}
			if !h.PlanManager.IsEncryptionAllowed(cust.PlanTier) {
				http.Error(w, "Plan Limit: Encryption is not available on your current plan. Upgrade to Pro.", http.StatusForbidden)
				return
			}
		}

		if err := h.Engine.RegisterPolicy(&p); err != nil {
			// SavePolicy returns a recognisable error on cross-tenant id collision
			// (fix #20). Surface as 409 so callers can react to "id taken" cleanly.
			if strings.Contains(err.Error(), "different customer") {
				http.Error(w, "Policy id already exists under a different customer", http.StatusConflict)
				return
			}
			http.Error(w, "Failed to register policy: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Audit the config-plane change (mirrors EventPolicyAttached, EventAgentCreated etc.)
		audit.Log(audit.AuditEntry{
			Event:       audit.EventPolicyCreated,
			CustomerID:  customerID,
			WorkspaceID: p.WorkspaceID,
			Result:      fmt.Sprintf("Created policy %s (%d rules)", p.ID, len(p.Rules)),
			Tags:        []string{"config_change", "policy_create"},
		})

		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"status": "created", "id": p.ID})
		return
	}

	policies, err := h.PolicyStore.ListPoliciesByCustomer(customerID)
	if err != nil || policies == nil {
		policies = []*policy.AgentPolicy{}
	}
	// Workspace filter (same shape as HandleListAgents above). Header absent
	// → return all; "sandbox"|"prod" → filter by that workspace's id.
	if kind := r.Header.Get("X-Workspace-Kind"); kind == "sandbox" || kind == "prod" {
		wantWS := h.CustomerStore.WorkspaceID(customerID, kind)
		filtered := make([]*policy.AgentPolicy, 0, len(policies))
		for _, p := range policies {
			if p.WorkspaceID == wantWS {
				filtered = append(filtered, p)
			}
		}
		policies = filtered
	}
	json.NewEncoder(w).Encode(policies)
}

// HandleExportPoliciesRaw returns policies as raw YAML-like text for the authenticated customer
func (h *ProxyHandler) HandleExportPoliciesRaw(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	policies, err := h.PolicyStore.ListPoliciesByCustomer(customerID)
	if err != nil || policies == nil {
		policies = []*policy.AgentPolicy{}
	}

	result := make(map[string]string)
	for _, p := range policies {
		content := "# Policy: " + p.Name + "\n"
		content += "id: " + p.ID + "\n"
		content += "guardrail_id: " + p.GuardrailID + "\n"
		content += "control_id: " + p.ControlID + "\n"
		content += "rules:\n"
		for _, rule := range p.Rules {
			content += "  - action: " + rule.Action + "\n"
			content += "    verdict: " + rule.Verdict + "\n"
			if rule.Condition != "" {
				content += "    condition: " + rule.Condition + "\n"
			}
		}
		result[p.ID+".yaml"] = content
	}
	json.NewEncoder(w).Encode(result)
}

// HandleSystemBlueprint returns the scanner and governor schema for the authenticated customer
func (h *ProxyHandler) HandleSystemBlueprint(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	guardrails, _ := h.PolicyStore.ListGuardrailsByCustomer(customerID)
	controls, _ := h.PolicyStore.ListControlGroupsByCustomer(customerID)

	var scannersSchema interface{}
	var governorsSchema interface{}
	if len(guardrails) > 0 {
		scannersSchema = guardrails[0].Scanners
	}
	if len(controls) > 0 {
		governorsSchema = controls[0]
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"scanners_schema":  scannersSchema,
		"governors_schema": governorsSchema,
	})
}
