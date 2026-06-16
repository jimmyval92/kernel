package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"encoding/base64"
	"log/slog"

	"github.com/onkernel/kernel/internal/actioncontext"
	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/crypto"
	"github.com/onkernel/kernel/internal/customer"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/identity"
	"github.com/onkernel/kernel/internal/intent"
	"github.com/onkernel/kernel/internal/plan"
	"github.com/onkernel/kernel/internal/policy"
	"github.com/onkernel/kernel/internal/scanner"
	"github.com/onkernel/kernel/internal/session"
	"github.com/onkernel/kernel/internal/token"
	"github.com/onkernel/kernel/internal/webhook"
)

// HandleAgentAction is the unified endpoint: POST /v1/agent-action
// It collapses session creation, policy evaluation, scanning, intent drift,
// token issuance, and webhook execution into a single atomic request, structured in 3 evaluation layers.
func (h *ProxyHandler) HandleAgentAction(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()
	apiKey := extractAuth(r)
	sessionIntent := r.Header.Get("X-Session-Intent")
	sessionID := r.Header.Get("X-Session-Id")
	// W1.11 — propagate the policy's regulatory_refs onto every audit entry
	// emitted from this request once a policy is in scope. Nil before policy
	// resolution; assigned to pol.RegulatoryRefs after Layer 3. Audit entries
	// emitted BEFORE policy resolution (auth failure, plan-limit denial)
	// carry no anchors — those events aren't tied to a specific policy's
	// regulatory framing.
	var policyAnchors []string

	// 1. Authentication (valid API key required)
	agent, err := h.AgentStore.Authenticate(apiKey)
	if err != nil {
		audit.Log(audit.AuditEntry{Event: audit.EventTokenDenied, Result: err.Error()})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Unauthorised"})
		return
	}

	// A2A lifecycle: an authorization-blocked agent is refused at the gate. The
	// agent can keep running externally, but cannot get a decision through Kernel.
	if agent.Blocked {
		audit.Log(audit.AuditEntry{
			Event: audit.EventAgentBlocked, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID,
			Result: "agent blocked by operator", Tags: []string{"blocked"},
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Agent has been blocked"})
		return
	}

	// 2. Parse Body
	var req AgentActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Invalid request body"})
		return
	}

	// 1a. Plan Enforcement: atomically check + increment the workspace's
	// monthly action counter. The deny boundary is the tier's HardActionCeiling
	// (Sandbox cap = ceiling = 5k; Pro cap = 50k, ceiling = 150k with overage
	// between; Enterprise unlimited). On denial we emit either
	// EventPlanLimitExceeded (cap exhaustion, upgrade-to-Pro signal) or
	// EventPlanCeilingHit (Pro hit the wall, upgrade-to-Enterprise signal).
	cust, custErr := h.CustomerStore.GetCustomer(agent.CustomerID)
	if custErr != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Failed to retrieve customer"})
		return
	}
	// Resolve workspace_id with a fallback to the customer's prod workspace
	// for legacy agents predating B3 wiring. The fallback goes away in PR3
	// when workspace_id flips to NOT NULL.
	workspaceID := agent.WorkspaceID
	if workspaceID == "" {
		workspaceID = h.CustomerStore.WorkspaceID(agent.CustomerID, "prod")
	}

	// #17 — shared admin + activation authorization gate. Identical logic runs
	// on every hot-path entrypoint (here, /v1/tokens, /v1/sessions) so a
	// blocked/unactivated customer can't bypass it by choosing the 3-step flow.
	sandboxWS := h.CustomerStore.WorkspaceID(agent.CustomerID, "sandbox")
	if gate := customerGate(cust, workspaceID, sandboxWS); gate.Denied {
		audit.Log(audit.AuditEntry{
			Event: audit.EventBlocked, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID,
			Action: req.Action,
			Result: gate.AuditMsg,
			Tags:   gate.Tags,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(gate.StatusCode)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: gate.Reason})
		return
	}

	usage, planErr := h.PlanManager.CheckActionAllowedWithOverride(r.Context(), workspaceID, cust.PlanTier, cust.ActionCeilingOverride)
	if pe, ok := plan.IsPlanLimit(planErr); ok {
		event := audit.EventPlanLimitExceeded
		if pe.CeilingHit {
			event = audit.EventPlanCeilingHit
		}
		audit.Log(audit.AuditEntry{
			Event: event, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID,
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Internal error during plan check"})
		return
	}
	// Soft-warning crossing: emit Warning header + audit exactly once. The
	// usage struct sets CrossedSoftWarning true only on the increment that
	// took the counter from <threshold to >=threshold, so subsequent requests
	// in the same period don't spam.
	if usage.CrossedSoftWarning {
		warning := NewSoftWarning(usage.Limit, usage.NewValue, usage.SoftWarningCap)
		WriteWarningHeader(w, warning)
		audit.Log(audit.AuditEntry{
			Event: audit.EventPlanSoftWarning, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID,
			Action: req.Action,
			Result: warning.Message,
			Tags:   []string{"soft_warning"},
		})
	}

	// 1b. Chain ID: Use provided CallingContext or Header or generate new one
	chainID := sessionID
	if req.CallingContext != nil && req.CallingContext.SessionID != "" {
		chainID = req.CallingContext.SessionID
	}
	if chainID == "" {
		chainID = uuid.New().String()
	}

	// 1b-A2A. Delegation chain (W4.2): if X-Kernel-Parent-Decision-Id is present
	// this action was delegated by another agent's decision. resolveDelegation
	// looks the parent up, enforces same-tenant + the depth cap, and returns the
	// linkage to stamp on this request's verdict rows. del is nil for the ordinary
	// single-agent flow. A reject is caller-identical for not-found and
	// cross-tenant (no existence fingerprinting — lessons.md #53); only the
	// internal audit event distinguishes them.
	del, delReject := h.resolveDelegation(r, agent.CustomerID)
	if delReject != nil {
		audit.Log(audit.AuditEntry{
			Event: delReject.Event, ChainID: chainID, AgentID: agent.ID,
			CustomerID: agent.CustomerID, WorkspaceID: workspaceID,
			Action: req.Action, Result: delReject.Msg, Tags: delReject.Tags,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(delReject.Status)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: delReject.Msg})
		return
	}

	// 1c. Get Governance Layers (GR -> CG -> Policy)
	policies := h.Engine.GetPoliciesForAgent(agent.ID)
	if len(policies) == 0 {
		audit.Log(audit.AuditEntry{
			Event:      "policy_denied",
			ChainID:    chainID,
			AgentID:    agent.ID,
			CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Action: req.Action,
			Result: "Agent has no policies attached. Execution blocked — all agents must have at least one governing policy.",
			Tags:   []string{"no_policy", "blocked"},
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(AgentActionResponse{
			Status: "blocked",
			Reason: "No policies attached to this agent. Attach a policy via Governance Explorer before executing actions.",
		})
		return
	}
	pol := policies[0]                 // Use first policy for Layer 1 & 2 legacy lookups
	policyAnchors = pol.RegulatoryRefs // W1.11 — anchors now in scope for all downstream audit events
	if del != nil {
		// A2A (W4.2): the delegated action's regulatory framing is the UNION of
		// the parent decision's anchors and this child policy's — so the chain is
		// demonstrably annotated end-to-end. Stamped onto every downstream audit
		// row via policyAnchors; the verdict row also carries the parent linkage
		// (see del.stamp below).
		policyAnchors = unionAnchors(del.ParentAnchors, policyAnchors)
	}

	// Audit: Authentication
	audit.Log(audit.AuditEntry{
		Event:   "auth_verified",
		ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors, Action: req.Action,
		Result: "Agent authentication and API Key validation passed.",
	})

	// --- LAYER 1: GUARDRAILS (Security) ---
	//
	// W1.10 — UNION semantics with the customer's default guardrail. The
	// homepage claims scanners "cannot be configured away"; that's only true
	// if EVERY request runs the default scanner set regardless of what the
	// policy attached. The default guardrail (`kernel_default_<customer_id>`)
	// is created at customer signup (`customer.Store.CreateCustomer`) and
	// backfilled for existing customers by migration 000024. The policy save
	// hook (`policy.PgPolicyStore.SavePolicy`) auto-attaches the default when
	// no explicit guardrail is set. This block is the eval-time
	// defense-in-depth: even if a policy somehow has GuardrailID="" (legacy
	// row, racy insert), the default scanners still run.
	//
	// Union math: a scanner type is enabled if EITHER the default OR the
	// explicit guardrail has it enabled. The default has all 5 enabled, so
	// in practice every request runs the full canonical set; an explicit
	// guardrail can only ADD configuration (sensitivity, patterns), never
	// disable a scanner.
	defaultGR := h.Engine.GetGuardrail(h.CustomerStore.DefaultGuardrailID(agent.CustomerID))
	var explicitGR *policy.GuardrailSet
	if pol != nil && pol.GuardrailID != "" && pol.GuardrailID != h.CustomerStore.DefaultGuardrailID(agent.CustomerID) {
		explicitGR = h.Engine.GetGuardrail(pol.GuardrailID)
	}
	if defaultGR != nil || explicitGR != nil {
		secretsOn := scannerEnabled(defaultGR, explicitGR, "secrets")
		piiOn := scannerEnabled(defaultGR, explicitGR, "pii")
		injectionOn := scannerEnabled(defaultGR, explicitGR, "injection")

		rawSecrets, rawPIIs, rawInjections := scanner.AnalyzeParams(req.Params, "")

		if secretsOn && len(rawSecrets) > 0 {
			h.respondSecurityBlock(w, chainID, agent, req.Action, "secrets", rawSecrets, policyAnchors)
			return
		}
		if piiOn && len(rawPIIs) > 0 {
			h.respondSecurityBlock(w, chainID, agent, req.Action, "pii", rawPIIs, policyAnchors)
			return
		}
		if injectionOn && len(rawInjections) > 0 {
			h.respondSecurityBlock(w, chainID, agent, req.Action, "injection", rawInjections, policyAnchors)
			return
		}

		// Audit: Guardrails
		audit.Log(audit.AuditEntry{
			Event:   "guardrails_checked",
			ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors, Action: req.Action,
			Result: "Guardrail scanners (PII, Secrets, Injection) executed via UNION(default, explicit). 0 violations found.",
		})
	}

	// --- LAYER 2: CONTROL GROUPS (Economics) ---
	if pol != nil && pol.ControlID != "" {
		cg := h.Engine.GetControlGroup(pol.ControlID)
		if cg != nil {
			if ok, err := h.ControlStore.CheckLimits(agent.ID, cg); !ok {
				h.respondControlBlock(w, chainID, agent, req.Action, err.Error(), policyAnchors)
				return
			}

			// Audit: Controls
			audit.Log(audit.AuditEntry{
				Event:   "controls_checked",
				ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors, Action: req.Action,
				Result: "Control Group economics checked. Limits and quotas are within bounds.",
			})
		}
	}

	// 4. Session Handling
	var sess *session.Session
	var active bool

	if sessionID != "" {
		// Use existing session
		sess, active = h.SessionStore.GetActiveSession(sessionID)
		if !active || sess.AgentID != agent.ID {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Session expired or invalid"})
			return
		}
	} else {
		// Legacy/Atomic mode: Create a fresh session for this single action
		intentKey := sessionIntent
		if _, ok := intent.Taxonomy[intentKey]; !ok {
			intentKey = inferIntentFromAction(req.Action)
		}
		if intentKey == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Could not determine session intent. Provide X-Session-Intent header."})
			return
		}

		sess = h.SessionStore.CreateSession(chainID, agent.ID, intentKey, 60*time.Minute)
		audit.Log(audit.AuditEntry{
			Event:      "session_created",
			ChainID:    sess.ID,
			AgentID:    agent.ID,
			CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Result: fmt.Sprintf("session_id: %s, intent: %s (Auto-created)", sess.ID, sess.Intent),
		})
	}

	// ==========================================
	// LAYER 2: CONTROL GROUP (Semi-Mutable)
	// Evaluation: PASS or DENY. Triggers CIRCUIT_OPEN.
	// ==========================================

	breaker := h.CircuitManager.GetBreaker(agent.ID)

	// Circuit Breaker (error threshold + short-term velocity + GOV-V-01
	// execution-divergence rate).
	if ok, msg := breaker.Check(); !ok {
		// ADR-0002 — circuit breaker is a control-group control (GOV-C-01).
		cbRationale := governance.ControlGroupBlock(req.Action, msg)
		// Attribute the denial: a divergence-tripped breaker carries
		// decision_source=circuit_breaker_divergence so an auditor (and the
		// GOV-V-01 acceptance bar) can tell loop-closure denials apart from
		// error/spend trips.
		decisionSource := ""
		if breaker.TrippedBy() == "circuit_breaker_divergence" {
			decisionSource = "circuit_breaker_divergence"
		}
		audit.Log(audit.AuditEntry{Event: audit.EventCircuitTrip, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors, DecisionSource: decisionSource, Result: msg, Rationale: &cbRationale})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable) // Circuit open
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: msg})
		return
	}

	// Extract amount for Spend Caps
	amount := 0.0
	if a, ok := req.Params["amount"]; ok {
		switch v := a.(type) {
		case float64:
			amount = v
		case int:
			amount = float64(v)
		}
	}
	currency := ""
	if c, ok := req.Params["currency"]; ok {
		currency, _ = c.(string)
	}

	// 3. Policy Enforcement — agent must have at least one policy
	pols := h.Engine.GetPoliciesForAgent(agent.ID)
	if len(pols) == 0 {
		audit.Log(audit.AuditEntry{
			Event: "policy_denied", ChainID: chainID, AgentID: agent.ID,
			Action: req.Action, Result: "Agent has no policies attached. Execution blocked.",
			Tags: []string{"no_policy", "blocked"},
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "No policies attached to this agent."})
		return
	}
	p := pols[0]

	// 3b. Control Group Check
	if p != nil && p.ControlID != "" {
		cg := h.Engine.GetControlGroup(p.ControlID)
		if cg != nil {
			if ok, err := h.ControlStore.CheckLimits(agent.ID, cg); !ok {
				// ADR-0002 — Layer-2 control-group breach (GOV-C-01).
				cgRationale := governance.ControlGroupBlock(req.Action, err.Error())
				audit.Log(audit.AuditEntry{
					Event: "blocked", ChainID: chainID, AgentID: agent.ID,
					Action: req.Action, Result: fmt.Sprintf("Control Group Block: %s", err.Error()),
					Tags:      []string{"control_failure"},
					Rationale: &cgRationale,
				})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: err.Error()})
				return
			}
		}
	}

	// Record action attempt against short-term breaker
	breaker.RecordRequest()

	// Layer 3 evaluation starts here...

	// ==========================================
	// LAYER 3: POLICIES (Customer Controls within bounds)
	// Evaluation: ALLOW, DENY, or REQUIRE_HUMAN
	// ==========================================

	// 6. Intent Enforcement Mode (Strict Scope restrictions -> DENY)
	ok2, driftMsg := intent.EvaluateDrift(sess.Intent, req.Action, req.Target)
	if !ok2 {
		// ADR-0002 — Layer-2 intent boundary block (GOV-I-01).
		intentRationale := governance.IntentDrift(sess.Intent, req.Action, req.Target, driftMsg)
		audit.Log(audit.AuditEntry{
			Event: "intent_drift", ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Action: req.Action, Result: driftMsg, Tags: []string{"suspicious"},
			Rationale: &intentRationale,
		})
		audit.Log(audit.AuditEntry{
			Event: "anomaly_detected", ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Action: req.Action, Tags: []string{"suspicious"},
			Result: fmt.Sprintf("severity: MEDIUM, reason: Agent drifted from session intent %s", sess.Intent),
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(AgentActionResponse{
			Status: "blocked", Reason: "Action drifts from declared session intent",
			Violations: []string{driftMsg},
		})
		return
	}

	// 8. Policy Evaluation (Action allowlists, amount thresholds, custom rules)
	policyRes, err := h.Engine.Evaluate(r.Context(), agent.ID, req.Action, req.Params)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(AgentActionResponse{Status: "blocked", Reason: "Internal policy engine error"})
		return
	}

	// 8b. A2A Permission Intersection (evaluate Caller's policy if this is a delegated chain)
	if req.CallingContext != nil && req.CallingContext.CallerAgentID != "" {
		callerRes, err := h.Engine.Evaluate(r.Context(), req.CallingContext.CallerAgentID, req.Action, req.Params)
		if err == nil && callerRes != nil {
			// Intersection Logic: DENY > REQUIRE_HUMAN > ALLOW
			if !callerRes.Approved {
				// Caller explicitly denied, override callee
				policyRes = callerRes
				policyRes.DenialReason = fmt.Sprintf("[A2A Caller Denied] %s", callerRes.DenialReason)
			} else if callerRes.Verdict == "REQUIRE_HUMAN" && policyRes.Approved {
				// Caller requires human, callee allowed -> elevate to REQUIRE_HUMAN
				policyRes.Verdict = "REQUIRE_HUMAN"
				policyRes.Approved = false
				policyRes.DenialReason = "[A2A Caller Escalation] Caller policy demands human approval for this delegated action."
			}
		}
	}

	// 8a. Evaluate Counterfactual Alternatives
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

	audit.Log(audit.AuditEntry{
		Event:      "policy_evaluated",
		ChainID:    chainID,
		AgentID:    agent.ID,
		CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
		Action: req.Action,
		Result: "Governance Policy: Evaluation successful.",
	})

	scope := token.Scope{
		ChainID: chainID, Action: req.Action, Target: req.Target,
		Amount: amount, Currency: currency, Params: req.Params,
	}

	// ADR-0004 — build the structured per-action context once (redacts IBANs
	// etc., truncates long SQL) and attach it to every outcome audit row
	// below. nil for unregistered actions → NULL context column.
	actionCtx := actioncontext.BuildContext(req.Action, req.Params)

	// 9. Policy Denied
	if !policyRes.Approved {
		// ADR-0002 — Layer-3 policy denial. An explicit rule DENY (Verdict
		// "DENY") is GOV-P-01; anything else (default_deny / no_policy_found —
		// an action the agent never declared) is the proud zero-trust
		// GOV-P-02 default-deny.
		var denyRationale governance.Rationale
		if policyRes.Verdict == "DENY" {
			denyRationale = governance.PolicyDeny(req.Action, policyRes.DenialReason)
		} else {
			denyRationale = governance.DefaultDeny(req.Action)
		}
		denyRow := audit.AuditEntry{
			Event: audit.EventTokenDenied, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Action: req.Action, Amount: amount, Currency: currency,
			ReasoningTrace: req.ReasoningTrace, Result: policyRes.DenialReason,
			Alternatives: evaluatedAlts,
			Rationale:    &denyRationale,
			Context:      actionCtx,
		}
		del.stamp(&denyRow) // A2A (W4.2) — chain a delegated DENY to its parent
		audit.Log(denyRow)

		// A2A scope violation: this DENY happened under a delegation — an
		// orchestrator ordered a child to do something the child's own policy
		// forbids. Durably FLAG the child (annotation only; we don't stop the
		// external agent) and record the violation against the orchestrator.
		if del != nil {
			reason := fmt.Sprintf("delegated action %q denied by policy (delegated by %s)", req.Action, del.ParentAgentID)
			if ferr := h.AgentStore.SetFlag(agent.ID, reason, true); ferr != nil {
				slog.Warn("a2a: failed to flag agent on scope violation", "agent_id", agent.ID, "error", ferr)
			}
			audit.Log(audit.AuditEntry{
				Event: audit.EventA2AScopeViolation, ChainID: chainID, AgentID: agent.ID,
				CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
				Action: req.Action, Result: reason, Tags: []string{"a2a", "scope_violation", "flagged"},
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(AgentActionResponse{
			Status: "denied", Reason: "Policy evaluation failed",
			Violations: []string{policyRes.DenialReason},
		})
		return
	}

	// 10. HITL Escalation
	if policyRes.Verdict == "REQUIRE_HUMAN" {
		// Plan enforcement: pending-approvals queue cap (503 per spec §2.3,
		// retry-able as humans drain the queue). Sandbox caps at 10;
		// Pro/Enterprise unlimited (limit value == 0 → skip check).
		planLimits := h.PlanManager.LimitsFor(cust.PlanTier)
		if planLimits.MaxPendingApprovals > 0 {
			pendingNow := len(h.ApprovalStore.ListPending(agent.CustomerID))
			if pendingNow >= planLimits.MaxPendingApprovals {
				audit.Log(audit.AuditEntry{
					Event: audit.EventPlanLimitExceeded, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: workspaceID,
					Action: req.Action,
					Result: fmt.Sprintf("pending approvals queue full: %d/%d on %s tier", pendingNow, planLimits.MaxPendingApprovals, cust.PlanTier),
					Tags:   []string{"plan_limit", "approvals", string(cust.PlanTier)},
				})
				WritePlanApprovalLimit(w, cust.PlanTier, pendingNow, planLimits.MaxPendingApprovals)
				return
			}
		}
		pending := h.ApprovalStore.CreatePending(agent.CustomerID, agent.ID, req.Action, scope, 48*time.Hour, chainID, policyAnchors)

		// 10b. Dispatch Notification (Non-blocking). W1.9-F — orchestrator
		// fans out legacy webhook + legacy slack incoming-webhook + NEW
		// Slack Block Kit (if integration enabled). See handler_slack_dispatch.go.
		// TODO(per-policy-channel): currently dispatches every REQUIRE_HUMAN to
		// customer_integrations.default_channel_id. When the first customer asks
		// for per-policy routing, add `policies.notify_channel_id VARCHAR(64) NULL`
		// and override the channel here when set. See ADR-0001.
		go h.dispatchRequireHumanNotifications(r.Context(), agent.CustomerID, agent, pending)

		// ADR-0002 — Layer-3 HITL escalation (GOV-P-01, REQUIRE_HUMAN verdict).
		escalationRationale := governance.PolicyRequireHuman(req.Action, policyRes.DenialReason)
		escalatedRow := audit.AuditEntry{
			Event: audit.EventEscalated, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Action: req.Action, Amount: amount, Currency: currency,
			Result:         fmt.Sprintf("approval_required: id %s", pending.ID),
			ReasoningTrace: req.ReasoningTrace, Alternatives: evaluatedAlts,
			DurationMs: time.Since(startTime).Milliseconds(),
			Rationale:  &escalationRationale,
			Context:    actionCtx,
		}
		del.stamp(&escalatedRow) // A2A (W4.2) — chain a delegated REQUIRE_HUMAN to its parent
		audit.Log(escalatedRow)

		// Sprint 03 §2 / ADR-0007 — email the customer's admins about the
		// pending approval. Dispatcher Send* is itself async; helper just
		// looks up the admin list. Errors are logged + dropped.
		h.emailHITLPending(r.Context(), agent.CustomerID, pending.ID, &escalationRationale)

		// Sprint 03 §4 — emit hitl.requested.
		h.emitWebhook(r.Context(), agent.CustomerID, webhook.EventHITLRequested, map[string]interface{}{
			"customer_id": agent.CustomerID,
			"agent_id":    agent.ID,
			"approval_id": pending.ID,
			"action":      req.Action,
			"amount":      amount,
			"currency":    currency,
			"chain_id":    chainID,
			"reason":      escalationRationale,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(AgentActionResponse{
			Status:     "pending_approval",
			ApprovalID: pending.ID,
			Message:    "Amount exceeds auto-approval threshold. Manual confirmation required.",
		})
		return
	}

	// 11. Auto-approved: Issue token + execute webhook in one shot

	// GOV-V-01 — compute the approved fingerprint over the material params and
	// stamp it on both the decision row and the issued token, so the egress
	// reconciler (/v1/execute) can verify what actually executed against what
	// was approved. decisionID is the EventTokenIssued row's id: returned to the
	// customer as decision_id and used as the reconciliation row's
	// parent_audit_id. A fingerprint error never blocks the action.
	approvedFP, fpInputs, fpErr := audit.FingerprintMaterialParams(req.Params)
	if fpErr != nil {
		slog.Debug("execution-verification: approved fingerprint skipped", "error", fpErr, "action", req.Action)
	}
	decisionID := uuid.New().String()
	scope.DecisionID = decisionID
	if fpErr == nil {
		scope.ApprovedFingerprint = approvedFP[:]
		scope.FingerprintInputs = fpInputs
	}

	// Record usage now that we know it's allowed
	h.ControlStore.RecordAction(agent.ID, req.Action, amount)

	tok := h.TokenStore.CreateToken(agent.ID, scope, 30*time.Second)
	tokenIssued := audit.AuditEntry{
		ID:    decisionID,
		Event: audit.EventTokenIssued, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
		Action: req.Action, Amount: amount, Currency: currency,
		ReasoningTrace: req.ReasoningTrace, Result: fmt.Sprintf("token_id: %s", tok.ID),
		Alternatives: evaluatedAlts,
		DurationMs:   time.Since(startTime).Milliseconds(),
		Context:      actionCtx,
	}
	if fpErr == nil {
		tokenIssued.ApprovedFingerprint = approvedFP[:]
		tokenIssued.FingerprintInputs = fpInputs
	}
	// A2A (W4.2): stamp the parent linkage onto the ALLOW decision row — this is
	// the row returned to the caller as decision_id and the chain node the
	// recursive chain-walk (#14) follows via parent_audit_id. No-op when del==nil.
	del.stamp(&tokenIssued)
	audit.Log(tokenIssued)

	// Overage tagging: any successful executed-action under Pro tier overage
	// (between cap and ceiling) carries the metered_overage tag so billing can
	// sum it for the customer's monthly invoice. Empty for non-overage tiers.
	executedTags := []string{}
	if usage != nil && usage.InOverage {
		executedTags = append(executedTags, "metered_overage")
	}

	// ADR-0002 — positive rationale for the executed/allowed path: every
	// governance layer cleared. Shared by both executed audit sites below.
	allowedRationale := governance.Allowed()

	// 12. Forward to target webhook
	resolved, resolveErr := h.resolveTarget(agent.CustomerID, req.Target)
	if resolveErr != nil {
		audit.Log(audit.AuditEntry{
			Event: audit.EventActionExecuted, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Action: req.Action, Amount: amount, Currency: currency,
			Result:    "executed (no webhook configured, action approved)",
			Tags:      executedTags,
			Rationale: &allowedRationale,
			Context:   actionCtx,
		})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(AgentActionResponse{
			Status:     "executed",
			TokenID:    tok.ID,
			DecisionID: decisionID,
			Result:     map[string]interface{}{"message": "Action approved and executed.", "token_id": tok.ID},
			Message:    fmt.Sprintf("Action %q approved and executed (no downstream webhook configured).", req.Action),
		})
		return
	}

	payload, _ := json.Marshal(scope)
	webhookCtx, webhookCancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer webhookCancel()
	resp, err := h.fireWebhook(webhookCtx, resolved, payload)
	if err != nil || resp.StatusCode >= 400 {
		h.CircuitManager.GetBreaker(agent.ID).RecordError()
		audit.Log(audit.AuditEntry{
			Event: audit.EventPolicyDenial, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
			Action: req.Action, Result: fmt.Sprintf("webhook_failed: %v", err),
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(AgentActionResponse{
			Status: "blocked", Reason: "Failed to call customer backend",
		})
		return
	}

	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	var resultMap map[string]interface{}
	json.Unmarshal(bodyBytes, &resultMap)

	h.CircuitManager.GetBreaker(agent.ID).RecordSpend(amount)
	h.ControlStore.RecordAction(agent.ID, req.Action, amount)

	// Encrypt response if policy requires it
	if pol.EncryptionEnabled {
		resultMap = h.encryptResult(resultMap, agent.CustomerID, chainID, agent.ID, req.Action)
		if resultMap == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(AgentActionResponse{
				Status: "blocked",
				Reason: "Encryption required but not available. Register a public key for this customer.",
			})
			return
		}
	}

	logResult, _ := json.Marshal(resultMap)
	audit.Log(audit.AuditEntry{
		Event: audit.EventActionExecuted, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: policyAnchors,
		Action: req.Action, Amount: amount, Currency: currency,
		Result:     string(logResult),
		DurationMs: time.Since(startTime).Milliseconds(),
		Tags:       executedTags,
		Rationale:  &allowedRationale,
		Context:    actionCtx,
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(AgentActionResponse{
		Status:     "executed",
		TokenID:    tok.ID,
		DecisionID: decisionID,
		Result:     resultMap,
		Message:    fmt.Sprintf("Action %q executed successfully.", req.Action),
	})
}

// customerGateResult is the outcome of customerGate. Denied=false means the
// request may proceed; otherwise the fields describe how to reject it. Kept
// transport-agnostic (no http.ResponseWriter) so each call site renders its
// own response envelope (AgentActionResponse vs http.Error) and audit row.
type customerGateResult struct {
	Denied     bool
	Reason     string   // client-facing reason string
	AuditMsg   string   // audit.AuditEntry.Result string
	StatusCode int      // HTTP status to write
	Tags       []string // audit tags
}

// customerGate is the shared admin + activation authorization gate applied on
// every hot-path entrypoint — atomic /v1/agent-action AND the 3-step
// /v1/sessions → /v1/tokens flow. Centralising it (#17) closes the bypass
// where the gate only guarded the atomic path. Fail-closed: a nil customer is
// denied.
//
//   - cust.Blocked            → admin block, applies to EVERY workspace.
//   - not Active + prod ws     → production activation gate; sandbox stays
//     usable pre-activation.
func customerGate(cust *customer.Customer, workspaceID, sandboxWorkspaceID string) customerGateResult {
	if cust == nil {
		return customerGateResult{
			Denied:     true,
			Reason:     "Customer account unavailable",
			AuditMsg:   "customer record missing (fail-closed)",
			StatusCode: http.StatusForbidden,
			Tags:       []string{"blocked"},
		}
	}
	if cust.Blocked {
		return customerGateResult{
			Denied:     true,
			Reason:     "Customer account blocked",
			AuditMsg:   "customer is blocked (admin action)",
			StatusCode: http.StatusForbidden,
			Tags:       []string{"admin", "blocked"},
		}
	}
	if activationGateBlocksProd(cust.Active, workspaceID, sandboxWorkspaceID) {
		return customerGateResult{
			Denied:     true,
			Reason:     "Customer not yet activated for production. Sandbox remains available.",
			AuditMsg:   "customer not yet activated for production",
			StatusCode: http.StatusForbidden,
			Tags:       []string{"activation_gate", "blocked", "prod"},
		}
	}
	return customerGateResult{}
}

// activationGateBlocksProd reports whether the production activation gate must
// reject this request: a not-yet-activated customer hitting a production
// workspace. Sandbox stays usable pre-activation, so the gate exempts only the
// customer's own sandbox workspace. Fail-closed — any other workspace
// (including the legacy empty→prod fallback) counts as production.
func activationGateBlocksProd(active bool, workspaceID, sandboxWorkspaceID string) bool {
	if active {
		return false
	}
	return workspaceID != sandboxWorkspaceID
}

// inferIntentFromAction maps an action to its taxonomy category
func inferIntentFromAction(action string) string {
	for category, cat := range intent.Taxonomy {
		for _, a := range cat.AllowedActions {
			if a == action {
				return category
			}
		}
	}
	return ""
}

// scannerEnabled returns true if either guardrail has the given scanner type
// enabled. UNION semantics per W1.10 — the default guardrail's scanners are
// always on, and an explicit guardrail can only add to that set, never
// disable. The `kind` argument is one of "secrets", "pii", "injection",
// "code_guard", "exfiltration".
func scannerEnabled(def, explicit *policy.GuardrailSet, kind string) bool {
	check := func(gr *policy.GuardrailSet) bool {
		if gr == nil {
			return false
		}
		switch kind {
		case "secrets":
			return gr.Scanners.Secrets.Enabled
		case "pii":
			return gr.Scanners.PII.Enabled
		case "injection":
			return gr.Scanners.Injection.Enabled
		case "code_guard":
			return gr.Scanners.CodeGuard.Enabled
		case "exfiltration":
			return gr.Scanners.Exfiltration.Enabled
		}
		return false
	}
	return check(def) || check(explicit)
}

func (h *ProxyHandler) respondSecurityBlock(w http.ResponseWriter, chainID string, agent *identity.Agent, action string, layer string, violations []scanner.Violation, regulatoryAnchor []string) {
	event := audit.EventSecurityBlocked
	switch layer {
	case "pii":
		event = audit.EventPIIDetected
	case "secrets":
		event = audit.EventSecretBlocked
	case "injection":
		event = audit.EventBlocked
	}

	// ADR-0002 — attach the structured Decision Rationale for the blocking
	// violation. The first violation is the one that tripped the block (the
	// scanner short-circuits the request on the first hit per type). rawValue
	// is "" — the scanner doesn't capture the matched substring yet; a
	// masked-value preview is a documented fast-follow.
	var rationale *governance.Rationale
	if len(violations) > 0 {
		r := governance.ScannerBlock(violations[0].Type, violations[0].Path, "")
		rationale = &r
	}

	audit.Log(audit.AuditEntry{
		Event: event, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: regulatoryAnchor,
		Action: action, Result: fmt.Sprintf("layer: %s, violations: %v", layer, violations),
		Tags:      []string{"suspicious", layer},
		Rationale: rationale,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	json.NewEncoder(w).Encode(AgentActionResponse{
		Status: "blocked",
		Reason: fmt.Sprintf("Security violation: %s detected", layer),
	})
}

// encryptResult encrypts a webhook result map using the customer's registered public key.
// Returns nil if encryption is required but cannot be performed (caller must block the response).
func (h *ProxyHandler) encryptResult(resultMap map[string]interface{}, customerID, chainID, agentID, action string) map[string]interface{} {
	cust, err := h.CustomerStore.GetCustomer(customerID)
	if err != nil || cust.PublicKeyPEM == "" {
		slog.Error("encryption_enabled but no public key registered — blocking response", "customer_id", customerID)
		return nil
	}

	pubKey, err := crypto.ParsePublicKeyPEM([]byte(cust.PublicKeyPEM))
	if err != nil {
		slog.Error("failed to parse customer public key", "customer_id", customerID, "error", err)
		return nil
	}

	resultJSON, err := json.Marshal(resultMap)
	if err != nil {
		slog.Error("failed to marshal result for encryption", "error", err)
		return nil
	}

	payload, err := crypto.Encrypt(resultJSON, pubKey, cust.PublicKeyID)
	if err != nil {
		slog.Error("envelope encryption failed", "error", err)
		return nil
	}

	audit.Log(audit.AuditEntry{
		Event:      audit.EventDataEncrypted,
		ChainID:    chainID,
		AgentID:    agentID,
		CustomerID: customerID,
		Action:     action,
		Result:     "Response encrypted with envelope encryption",
		Tags:       []string{"encryption"},
	})

	return map[string]interface{}{
		"encrypted":   true,
		"ciphertext":  base64.StdEncoding.EncodeToString(payload.Ciphertext),
		"wrapped_dek": base64.StdEncoding.EncodeToString(payload.WrappedDEK),
		"key_id":      payload.KeyID,
		"nonce":       base64.StdEncoding.EncodeToString(payload.Nonce),
	}
}

func (h *ProxyHandler) respondControlBlock(w http.ResponseWriter, chainID string, agent *identity.Agent, action string, reason string, regulatoryAnchor []string) {
	// ADR-0002 — Layer-2 control-group breach (GOV-C-01).
	cgRationale := governance.ControlGroupBlock(action, reason)
	audit.Log(audit.AuditEntry{
		Event: audit.EventControlBlocked, ChainID: chainID, AgentID: agent.ID, CustomerID: agent.CustomerID, WorkspaceID: agent.WorkspaceID, RegulatoryAnchor: regulatoryAnchor,
		Action: action, Result: reason,
		Tags:      []string{"economic_governance"},
		Rationale: &cgRationale,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	json.NewEncoder(w).Encode(AgentActionResponse{
		Status: "blocked",
		Reason: reason,
	})
}
