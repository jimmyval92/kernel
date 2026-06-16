package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/intent"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/scanner"
	"github.com/onkernel/kernel/internal/token"
	"github.com/onkernel/kernel/internal/webhook"
)

func (h *ProxyHandler) HandleCreateSession(w http.ResponseWriter, r *http.Request) {
	apiKey := extractAuth(r)

	// 1. Authenticate
	agent, err := h.AgentStore.Authenticate(apiKey)
	if err != nil {
		audit.Log(audit.AuditEntry{Event: audit.EventTokenDenied, Result: err.Error()})
		http.Error(w, "Unauthorised", http.StatusUnauthorized)
		return
	}
	if agent.Blocked {
		audit.Log(audit.AuditEntry{Event: audit.EventAgentBlocked, AgentID: agent.ID, CustomerID: agent.CustomerID, Result: "agent blocked by operator", Tags: []string{"blocked"}})
		http.Error(w, "Agent has been blocked", http.StatusForbidden)
		return
	}

	// #17 — honor the admin/activation gate at session creation too, so a
	// blocked or unactivated customer can't even open a session on the 3-step
	// flow. Fail-closed if the customer record can't be loaded.
	cust, custErr := h.CustomerStore.GetCustomer(agent.CustomerID)
	workspaceID := agent.WorkspaceID
	if workspaceID == "" {
		workspaceID = h.CustomerStore.WorkspaceID(agent.CustomerID, "prod")
	}
	sandboxWS := h.CustomerStore.WorkspaceID(agent.CustomerID, "sandbox")
	var gateCust *customer.Customer
	if custErr == nil {
		gateCust = cust
	}
	if gate := customerGate(gateCust, workspaceID, sandboxWS); gate.Denied {
		audit.Log(audit.AuditEntry{
			Event: audit.EventBlocked, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID,
			Result: gate.AuditMsg,
			Tags:   gate.Tags,
		})
		http.Error(w, gate.Reason, gate.StatusCode)
		return
	}

	var req SessionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Intent == "" {
		http.Error(w, "Bad request: missing intent", http.StatusBadRequest)
		return
	}

	// 2. Validate Intent maps to Taxonomy
	if _, ok := intent.Taxonomy[req.Intent]; !ok {
		http.Error(w, "Bad request: unrecognised intent", http.StatusBadRequest)
		return
	}

	// 3. Create Session with 60 min TTL default
	sess := h.SessionStore.CreateSession("", agent.ID, req.Intent, 60*time.Minute)

	audit.Log(audit.AuditEntry{
		Event:   "session_created",
		ChainID: sess.ID,
		AgentID: agent.ID,
		Result:  fmt.Sprintf("session_id: %s, intent: %s", sess.ID, sess.Intent),
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(sess)
}

// W1.11 + W1.9-F.anchors: policyAnchors are assigned once the agent's policy
// is resolved (just before Engine.Evaluate), then threaded into every
// downstream audit.Log call AND the CreatePending row. The 3-step legacy
// path resolves policy LATER than the atomic path (scanner block runs first
// here at L152, vs after policy in handler_agent_action.go), so the early
// scanner-block audit entries here stay anchorless — that's the bounded
// scope of the W1.9-F backport. A future cleanup could reorder the scanner
// block to mirror the atomic path; out of scope for W1.9.
func (h *ProxyHandler) HandleTokenExchange(w http.ResponseWriter, r *http.Request) {
	apiKey := extractAuth(r)
	reasoning := r.Header.Get("X-Reasoning-Trace")
	var policyAnchors []string // populated below before Engine.Evaluate

	var req TokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	// 1b. Chain ID: Priority is X-Session-Id header -> JSON body -> Fresh UUID
	chainID := r.Header.Get("X-Session-Id")
	if chainID == "" {
		chainID = req.SessionID
	}
	if chainID == "" {
		chainID = uuid.New().String()
	}

	// 1. Authenticate
	agent, err := h.AgentStore.Authenticate(apiKey)
	if err != nil {
		audit.Log(audit.AuditEntry{Event: audit.EventTokenDenied, ChainID: chainID, Result: err.Error()})
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if agent.Blocked {
		audit.Log(audit.AuditEntry{Event: audit.EventAgentBlocked, AgentID: agent.ID, CustomerID: agent.CustomerID, ChainID: chainID, Result: "agent blocked by operator", Tags: []string{"blocked"}})
		http.Error(w, "Agent has been blocked", http.StatusForbidden)
		return
	}

	// 1b. Plan Enforcement: atomically check + increment workspace action
	// counter. Mirrors the logic in HandleAgentAction — see that handler for
	// the rationale on ceiling-vs-cap event distinction.
	cust, custErr := h.CustomerStore.GetCustomer(agent.CustomerID)
	if custErr != nil {
		http.Error(w, "Failed to retrieve customer", http.StatusInternalServerError)
		return
	}
	workspaceID := agent.WorkspaceID
	if workspaceID == "" {
		workspaceID = h.CustomerStore.WorkspaceID(agent.CustomerID, "prod")
	}

	// #17 — same admin + activation gate as /v1/agent-action. Without this the
	// 3-step flow (sessions → tokens) issued tokens for blocked/unactivated
	// customers that the atomic path would have refused.
	sandboxWS := h.CustomerStore.WorkspaceID(agent.CustomerID, "sandbox")
	if gate := customerGate(cust, workspaceID, sandboxWS); gate.Denied {
		audit.Log(audit.AuditEntry{
			Event: audit.EventBlocked, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID, ChainID: chainID,
			Action: req.Action,
			Result: gate.AuditMsg,
			Tags:   gate.Tags,
		})
		http.Error(w, gate.Reason, gate.StatusCode)
		return
	}

	// A2A delegation (W4.2) — same as /v1/agent-action: resolve the parent
	// decision from X-Kernel-Parent-Decision-Id (same-tenant + depth cap) so the
	// 3-step token flow can't bypass delegation handling. nil for single-agent.
	del, delReject := h.resolveDelegation(r, agent.CustomerID)
	if delReject != nil {
		audit.Log(audit.AuditEntry{
			Event: delReject.Event, ChainID: chainID, AgentID: agent.ID,
			CustomerID: agent.CustomerID, WorkspaceID: workspaceID,
			Action: req.Action, Result: delReject.Msg, Tags: delReject.Tags,
		})
		http.Error(w, delReject.Msg, delReject.Status)
		return
	}

	usage, planErr := h.PlanManager.CheckActionAllowedWithOverride(r.Context(), workspaceID, cust.PlanTier, cust.ActionCeilingOverride)
	if pe, ok := plan.IsPlanLimit(planErr); ok {
		event := audit.EventPlanLimitExceeded
		if pe.CeilingHit {
			event = audit.EventPlanCeilingHit
		}
		audit.Log(audit.AuditEntry{
			Event: event, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID, ChainID: chainID,
			Action: req.Action,
			Result: pe.Error(),
			Tags:   []string{"plan_limit", string(pe.Tier)},
		})
		if pe.CeilingHit {
			WritePlanCeilingHit(w, pe.Tier, pe.Current, pe.Cap)
		} else {
			WritePlanLimitExceeded(w, pe.Limit, pe.Tier, pe.Current, pe.Cap)
		}
		return
	}
	if planErr != nil {
		slog.Warn("CheckActionAllowed unexpected error", "error", planErr, "workspace_id", workspaceID)
		http.Error(w, "Internal error during plan check", http.StatusInternalServerError)
		return
	}
	if usage.CrossedSoftWarning {
		warning := NewSoftWarning(usage.Limit, usage.NewValue, usage.SoftWarningCap)
		WriteWarningHeader(w, warning)
		audit.Log(audit.AuditEntry{
			Event: audit.EventPlanSoftWarning, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID, ChainID: chainID,
			Action: req.Action,
			Result: warning.Message,
			Tags:   []string{"soft_warning"},
		})
	}

	// 1c. Check Circuit Breaker
	breaker := h.CircuitManager.GetBreaker(agent.ID)
	if ok, msg := breaker.Check(); !ok {
		audit.Log(audit.AuditEntry{Event: audit.EventCircuitTrip, AgentID: agent.ID, ChainID: chainID, Result: msg})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "circuit_open", "error": msg})
		return
	}

	// STEP -1 & -0.5: Scan Parameters for Secrets, PII and Injections
	secrets, piis, injections := scanner.AnalyzeParams(req.Params, "")
	if len(secrets) > 0 {
		audit.Log(audit.AuditEntry{
			Event:      audit.EventSecretBlocked,
			CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID,
			ChainID: chainID,
			AgentID: agent.ID,
			Action:  req.Action,
			Result:  fmt.Sprintf("%d secrets detected", len(secrets)),
			Tags:    []string{"suspicious"},
		})
		audit.Log(audit.AuditEntry{
			Event:      "anomaly_detected",
			CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID,
			ChainID: chainID,
			AgentID: agent.ID,
			Action:  req.Action,
			Result:  "severity: HIGH, reason: Attempt to exfiltrate recognised secrets",
			Tags:    []string{"suspicious"},
		})
		http.Error(w, "Request Blocked: Highly sensitive credential detected in parameters", http.StatusForbidden)
		return
	}

	if len(injections) > 0 {
		audit.Log(audit.AuditEntry{
			Event:      audit.EventBlocked,
			CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID,
			ChainID: chainID,
			AgentID: agent.ID,
			Action:  req.Action,
			Result:  "severity: HIGH, reason: Prompt injection/jailbreak attempt detected",
			Tags:    []string{"suspicious", "injection"},
		})
		http.Error(w, "Security violation: Unauthorized instruction override detected (OWASP LLM01)", http.StatusForbidden)
		return
	}

	if len(piis) > 0 {
		audit.Log(audit.AuditEntry{
			Event:      audit.EventPIIDetected,
			CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID,
			ChainID: chainID,
			AgentID: agent.ID,
			Action:  req.Action,
			Result:  fmt.Sprintf("%d PII fields detected", len(piis)),
			Tags:    []string{"pii_leak"},
		})
		http.Error(w, "Request Blocked: Sensitive PII detected in request parameters", http.StatusForbidden)
		return
	}

	// STEP 0: Verify Session
	if req.SessionID == "" {
		http.Error(w, "Session ID required", http.StatusUnauthorized)
		return
	}
	sess, active := h.SessionStore.GetActiveSession(req.SessionID)
	if !active || sess.AgentID != agent.ID {
		http.Error(w, "Session expired or invalid", http.StatusUnauthorized)
		return
	}

	// STEP 0.5: Intent Drift Detection
	ok, driftMsg := intent.EvaluateDrift(sess.Intent, req.Action, req.Target)
	if !ok {
		audit.Log(audit.AuditEntry{
			Event:   "intent_drift",
			ChainID: chainID,
			AgentID: agent.ID,
			Action:  req.Action,
			Result:  driftMsg,
			Tags:    []string{"suspicious"},
		})
		audit.Log(audit.AuditEntry{
			Event:   "anomaly_detected",
			ChainID: chainID,
			AgentID: agent.ID,
			Action:  req.Action,
			Result:  fmt.Sprintf("severity: MEDIUM, reason: Agent drifted from session intent %s", sess.Intent),
			Tags:    []string{"suspicious"},
		})
		http.Error(w, "Action drifts from declared session intent", http.StatusForbidden)
		return
	}

	// Extract amount/currency for auditing/scopes
	var amount float64
	if a, ok := req.Params["amount"]; ok {
		switch v := a.(type) {
		case float64:
			amount = v
		case int:
			amount = float64(v)
		}
	}
	currency, _ := req.Params["currency"].(string)
	if rt, ok := req.Params["reasoning_trace"].(string); ok {
		reasoning = rt
	}

	// 2. Evaluate Policy. Resolve policies first so we can capture the
	// matched policy's RegulatoryRefs onto every downstream audit entry +
	// the pending_approvals row (W1.9-F.anchors per PSE Tue note). Mirrors
	// the handler_agent_action.go pattern at lines 148-168.
	policies := h.Engine.GetPoliciesForAgent(agent.ID)
	if len(policies) > 0 {
		policyAnchors = policies[0].RegulatoryRefs
	}
	if del != nil {
		// A2A (W4.2) — union the parent decision's anchors with this child
		// policy's so every downstream audit row is annotated end-to-end.
		policyAnchors = unionAnchors(del.ParentAnchors, policyAnchors)
	}
	var res *policy.EvaluationResult
	res, err = h.Engine.Evaluate(r.Context(), agent.ID, req.Action, req.Params)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// 2a. Evaluate Counterfactual Alternatives if present
	var evaluatedAlts []map[string]interface{}
	if len(req.Alternatives) > 0 {
		for _, alt := range req.Alternatives {
			altRes, _ := h.Engine.Evaluate(r.Context(), agent.ID, alt.Action, alt.Params)

			evaluatedAlts = append(evaluatedAlts, map[string]interface{}{
				"action":         alt.Action,
				"reason":         alt.Reason,
				"would_approve":  altRes != nil && altRes.Approved,
				"requires_human": altRes != nil && altRes.Verdict == "REQUIRE_HUMAN",
			})
		}
	}

	if !res.Approved {
		deniedRow := audit.AuditEntry{
			Event:            audit.EventTokenDenied,
			ChainID:          chainID,
			AgentID:          agent.ID,
			Action:           req.Action,
			Amount:           amount,
			Currency:         currency,
			ReasoningTrace:   reasoning,
			Result:           res.DenialReason,
			Alternatives:     evaluatedAlts,
			RegulatoryAnchor: policyAnchors,
		}
		del.stamp(&deniedRow) // A2A (W4.2)
		audit.Log(deniedRow)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(res)
		return
	}

	scope := token.Scope{
		ChainID:  chainID,
		Action:   req.Action,
		Target:   req.Target,
		Amount:   amount,
		Currency: currency,
		Params:   req.Params,
	}

	// 2b. Human Approval Required?
	if res.Verdict == "REQUIRE_HUMAN" {
		pending := h.ApprovalStore.CreatePending(agent.CustomerID, agent.ID, req.Action, scope, 48*time.Hour, chainID, policyAnchors)

		// W1.9-F — dispatch to all configured notification channels in a
		// non-blocking goroutine. Mirrors the handler_agent_action.go shape.
		// dispatchRequireHumanNotifications is implemented in
		// handler_slack_dispatch.go alongside the Slack-specific path.
		go h.dispatchRequireHumanNotifications(r.Context(), agent.CustomerID, agent, pending)

		escalatedRow := audit.AuditEntry{
			Event:            audit.EventEscalated,
			ChainID:          chainID,
			AgentID:          agent.ID,
			Action:           req.Action,
			Amount:           amount,
			Currency:         currency,
			Result:           fmt.Sprintf("approval_required: id %s", pending.ID),
			ReasoningTrace:   reasoning,
			Alternatives:     evaluatedAlts,
			RegulatoryAnchor: policyAnchors,
		}
		del.stamp(&escalatedRow) // A2A (W4.2)
		audit.Log(escalatedRow)

		// Sprint 03 §2 / ADR-0007 — HITL pending email. The 3-step flow doesn't
		// carry a structured rationale here; helper falls back to the generic
		// "approval needed" body keyed on customer_id + approval_id.
		h.emailHITLPending(r.Context(), agent.CustomerID, pending.ID, nil)

		// Sprint 03 §4 — emit hitl.requested.
		h.emitWebhook(r.Context(), agent.CustomerID, webhook.EventHITLRequested, map[string]interface{}{
			"customer_id": agent.CustomerID,
			"agent_id":    agent.ID,
			"approval_id": pending.ID,
			"action":      req.Action,
			"amount":      amount,
			"currency":    currency,
			"chain_id":    chainID,
		})

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":      "pending_approval",
			"approval_id": pending.ID,
			"message":     "Amount exceeds auto-approval threshold. Manual confirmation required.",
		})
		return
	}

	// 3. Issue Token
	token := h.TokenStore.CreateToken(agent.ID, scope, 30*time.Second)

	tokenIssued := audit.AuditEntry{
		Event:            audit.EventTokenIssued,
		ChainID:          chainID,
		AgentID:          agent.ID,
		Action:           req.Action,
		Amount:           amount,
		Currency:         currency,
		ReasoningTrace:   reasoning,
		Result:           fmt.Sprintf("token_id: %s", token.ID),
		Alternatives:     evaluatedAlts,
		RegulatoryAnchor: policyAnchors,
	}
	del.stamp(&tokenIssued) // A2A (W4.2) — chain the delegated ALLOW decision to its parent
	audit.Log(tokenIssued)

	resp := TokenResponse{
		TokenID:   token.ID,
		ExpiresAt: token.ExpiresAt.Format(time.RFC3339),
		ScopedTo:  token.Scope,
		Status:    "approved",
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (h *ProxyHandler) HandleExecution(w http.ResponseWriter, r *http.Request) {
	agentID := r.Header.Get("X-Agent-ID")
	tokenID := r.Header.Get("X-Token-ID")
	customerID := r.Header.Get("X-Customer-ID")

	// 1. Validate Token
	tok, ok := h.TokenStore.GetAndConsume(tokenID)
	if !ok {
		h.CircuitManager.GetBreaker(agentID).RecordError()
		http.Error(w, "Token invalid or expired", http.StatusGone)
		return
	}

	if tok.AgentID != agentID {
		h.CircuitManager.GetBreaker(agentID).RecordError()
		http.Error(w, "Token mismatch", http.StatusForbidden)
		return
	}

	// GOV-V-01 — optional execution verification. The agent may POST what it
	// ACTUALLY executed; Kernel reconciles it against the approved fingerprint
	// stamped on the token at ALLOW time and appends a signed
	// execution_reconciled row. Absent executed_params → legacy behaviour
	// (forward the approved scope, no reconciliation).
	var execReq ExecuteRequest
	if body, _ := io.ReadAll(r.Body); len(body) > 0 {
		_ = json.Unmarshal(body, &execReq)
	}
	verifying := execReq.ExecutedParams != nil
	if verifying {
		// Feature gate (§2): Sandbox never, Pro requires the add-on flag,
		// Enterprise bundled. Read per-request off the customer row so an admin
		// override takes effect immediately. Gate off → silent: skip
		// reconciliation entirely (no fingerprint overhead), fall back to legacy
		// forwarding of the approved scope.
		cust, custErr := h.CustomerStore.GetCustomer(customerID)
		if custErr != nil || !h.PlanManager.IsExecutionVerificationAllowed(cust.PlanTier, cust.ExecutionVerificationEnabled) {
			slog.Debug("execution verification not enabled for customer; skipping reconciliation", "customer_id", customerID)
			verifying = false
		} else {
			// Cross-tenant guard (§3): if the agent stamps an X-Kernel-Decision-Id,
			// it MUST belong to this customer. A smuggled decision_id pointing at
			// another tenant's decision is rejected 403 + audited against the
			// ATTEMPTING customer — never reconciled. Absent header → reconcile
			// against the token's own (inherently same-tenant) decision.
			if claimed := r.Header.Get("X-Kernel-Decision-Id"); claimed != "" {
				if _, ok := h.decisionBelongsToCustomer(claimed, customerID); !ok {
					audit.Log(audit.AuditEntry{
						Event:      audit.EventCrossTenantRejected,
						ChainID:    tok.Scope.ChainID,
						AgentID:    agentID,
						CustomerID: customerID,
						Action:     tok.Scope.Action,
						Result:     "execution verification: X-Kernel-Decision-Id not owned by this customer",
						Tags:       []string{"cross_tenant"},
					})
					http.Error(w, "Decision not found for this customer", http.StatusForbidden)
					return
				}
			}
			h.reconcileExecution(agentID, customerID, tok.Scope, execReq.ExecutedParams, execReq.ExecutedAction)
		}
	}

	// 2. HTTP POST to Webhook
	resolved, resolveErr := h.resolveTarget(customerID, tok.Scope.Target)
	if resolveErr != nil {
		h.CircuitManager.GetBreaker(agentID).RecordError()
		http.Error(w, "Target webhook not configured", http.StatusBadRequest)
		return
	}

	// Forward what actually executed (the verified payload) when present;
	// otherwise the approved scope (legacy behaviour).
	fwdScope := tok.Scope
	if verifying {
		fwdScope.Params = execReq.ExecutedParams
		if execReq.ExecutedAction != "" {
			fwdScope.Action = execReq.ExecutedAction
		}
	}
	payload, _ := json.Marshal(fwdScope)
	webhookCtx, webhookCancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer webhookCancel()
	resp, err := h.fireWebhook(webhookCtx, resolved, payload)

	if err != nil || resp.StatusCode >= 400 {
		h.CircuitManager.GetBreaker(agentID).RecordError()
		audit.Log(audit.AuditEntry{
			Event:      audit.EventPolicyDenial,
			ChainID:    tok.Scope.ChainID,
			AgentID:    agentID,
			CustomerID: customerID,
			Action:     tok.Scope.Action,
			Result:     fmt.Sprintf("webhook_failed: %v", err),
		})
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]interface{}{"error": "Failed to call customer backend", "status": "failed"})
		return
	}

	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	var resultMap map[string]interface{}
	json.Unmarshal(bodyBytes, &resultMap)

	h.CircuitManager.GetBreaker(agentID).RecordSpend(tok.Scope.Amount)

	// Encrypt response if agent's policy requires it
	policies := h.Engine.GetPoliciesForAgent(agentID)
	if len(policies) > 0 && policies[0].EncryptionEnabled {
		resultMap = h.encryptResult(resultMap, customerID, tok.Scope.ChainID, agentID, tok.Scope.Action)
		if resultMap == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "blocked",
				"reason": "Encryption required but not available. Register a public key for this customer.",
			})
			return
		}
	}

	logResult, _ := json.Marshal(resultMap)

	logEntry := audit.AuditEntry{
		Event:      audit.EventActionExecuted,
		ChainID:    tok.Scope.ChainID,
		AgentID:    agentID,
		CustomerID: customerID,
		Action:     tok.Scope.Action,
		Amount:     tok.Scope.Amount,
		Currency:   tok.Scope.Currency,
		Result:     string(logResult),
	}
	audit.Log(logEntry)

	proxyResp := map[string]interface{}{
		"status":         "executed",
		"token_consumed": true,
		"action":         tok.Scope.Action,
		"target_result":  resultMap,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(proxyResp)
}
