package proxy

// GOV-V-01 execution verification — the egress reconciler.
// Implements execution-verification-v1.md §1.3-§1.6: at the customer_targets
// egress (/v1/execute), compare what the agent ACTUALLY executed against what
// was approved at the gate (carried on the consumed token's scope), and append
// a signed execution_reconciled row to the audit chain. Deterministic — Kernel
// computes both fingerprints; the customer never self-reports.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"reflect"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/token"
)

// ExecuteRequest is the optional body of POST /v1/execute. When ExecutedParams
// is present the agent is opting into execution verification: Kernel reconciles
// those params against the approved fingerprint and forwards them downstream.
// Absent → legacy behaviour (forward the approved scope; no reconciliation).
type ExecuteRequest struct {
	ExecutedParams map[string]interface{} `json:"executed_params,omitempty"`
	ExecutedAction string                 `json:"executed_action,omitempty"`
}

// reconcileExecution fingerprints the executed material params, classifies the
// divergence against the approved fingerprint on the token scope, and emits the
// signed execution_reconciled row (parent_audit_id → the ALLOW decision).
// Returns the result (one of the six divergence types). The row rides the
// existing chain compute via audit.Log → ComputeAndAppend — no bypass.
func (h *ProxyHandler) reconcileExecution(agentID, customerID string, sc token.Scope, executedParams map[string]any, executedAction string) string {
	if executedAction == "" {
		executedAction = sc.Action
	}
	executedFP, _, fpErr := audit.FingerprintMaterialParams(executedParams)

	result, summary := classifyDivergence(sc, executedParams, executedAction, executedFP, fpErr != nil)

	rationale := governance.ExecutionVerification(result, summary)
	resultJSON := map[string]any{
		"control_id":               "GOV-V-01",
		"result":                   result,
		"approved_fingerprint_hex": hex.EncodeToString(sc.ApprovedFingerprint),
		"executed_fingerprint_hex": hex.EncodeToString(executedFP[:]),
		"divergence_summary":       summary,
		"result_quality":           "deterministic",
		"source":                   "customer_targets",
	}
	audit.Log(audit.AuditEntry{
		Event:          audit.EventExecutionReconciled,
		DecisionSource: "kernel_proxy",
		ChainID:        sc.ChainID,
		AgentID:        agentID,
		CustomerID:     customerID,
		Action:         sc.Action,
		Amount:         sc.Amount,
		Currency:       sc.Currency,
		ParentAuditID:  sc.DecisionID, // chain-covered (omitempty) — tamper-evident link
		Result:         resultJSON,
		Rationale:      &rationale,
	})

	// GOV-V-01 §1.7 — feed the divergence into GOV-C-01. Every non-match
	// increments the per-agent divergence counter; crossing the threshold trips
	// the breaker so subsequent actions are denied. Deterministic loop closure.
	if result != "match" {
		if justTripped := h.CircuitManager.GetBreaker(agentID).RecordDivergence(); justTripped {
			audit.Log(audit.AuditEntry{
				Event:          audit.EventCircuitTrippedByDivergence,
				DecisionSource: "circuit_breaker_divergence",
				ChainID:        sc.ChainID,
				AgentID:        agentID,
				CustomerID:     customerID,
				Action:         sc.Action,
				Result:         fmt.Sprintf("divergence rate threshold reached; circuit opened (last result: %s)", result),
				Tags:           []string{"circuit_breaker", "divergence"},
			})
		}
	}
	return result
}

// classifyDivergence maps a fingerprint comparison + action check onto one of
// the egress-time divergence types. approved_not_executed (the absence of an
// egress) is detected out-of-band by a sweep, not here.
func classifyDivergence(sc token.Scope, executedParams map[string]any, executedAction string, executedFP [32]byte, fpErr bool) (result, summary string) {
	// No approved fingerprint to verify against (legacy token / un-fingerprintable
	// execution) → the execution couldn't be correlated to an approved decision.
	if len(sc.ApprovedFingerprint) == 0 || fpErr {
		return "unmatched_execution", "execution could not be correlated to an approved decision"
	}
	if executedAction != sc.Action {
		return "action_substitution", fmt.Sprintf("approved action %q, executed action %q", sc.Action, executedAction)
	}
	if bytes.Equal(executedFP[:], sc.ApprovedFingerprint) {
		return "match", ""
	}
	approvedMat := audit.MaterialParams(sc.Params, audit.DefaultMaterialFields)
	executedMat := audit.MaterialParams(executedParams, audit.DefaultMaterialFields)
	if !reflect.DeepEqual(approvedMat["counterparty"], executedMat["counterparty"]) {
		return "target_drift", fmt.Sprintf("approved counterparty %v, executed counterparty %v", approvedMat["counterparty"], executedMat["counterparty"])
	}
	return "param_drift", driftSummary(approvedMat, executedMat)
}

func driftSummary(approved, executed map[string]any) string {
	for _, f := range audit.DefaultMaterialFields {
		if !reflect.DeepEqual(approved[f], executed[f]) {
			return fmt.Sprintf("approved %s %v, executed %s %v", f, approved[f], f, executed[f])
		}
	}
	return "material params diverged"
}
