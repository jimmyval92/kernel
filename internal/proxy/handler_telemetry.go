package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
)

// HandleCircuitStatus returns the current state of all circuit breakers
func (h *ProxyHandler) HandleCircuitStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.CircuitManager.GetStatus())
}

// HandleCircuitReset resets a circuit breaker by agent ID
func (h *ProxyHandler) HandleCircuitReset(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	h.CircuitManager.Reset(id)
	w.WriteHeader(http.StatusOK)
}

// HandleKPIs returns key performance indicators for the authenticated customer.
// Workspace-scoped when X-Workspace-Kind is "sandbox" or "prod"; customer-wide
// otherwise. The dashboard's apiFetch attaches the header automatically so
// the Sandbox/Production switcher sees workspace-specific numbers.
//
// NOTE: pending_approvals stays customer-wide because `pending_approvals` has
// no workspace_id column yet (schema gap). Track as a known issue — for
// demos, the count may include other-workspace pendings. Fix requires
// migration adding workspace_id to pending_approvals + populating from
// agents.workspace_id at write time.
func (h *ProxyHandler) HandleKPIs(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	daysStr := r.URL.Query().Get("days")
	days := 1
	if daysStr != "" {
		fmt.Sscanf(daysStr, "%d", &days)
	}

	workspaceID := ""
	if kind := r.Header.Get("X-Workspace-Kind"); kind == "sandbox" || kind == "prod" {
		workspaceID = h.CustomerStore.WorkspaceID(customerID, kind)
	}

	stats, _ := h.AuditStore.GetGlobalStats(customerID, workspaceID, days)
	allow := stats["allow"]
	deny := stats["deny"]
	blocked := stats["blocked"]
	human := stats["human"]

	json.NewEncoder(w).Encode(map[string]int{
		"allow_count":         allow,
		"deny_count":          deny,
		"blocked_count":       blocked,
		"require_human_count": human,
		"pending_approvals":   len(h.ApprovalStore.ListPending(customerID)),
	})
}

// HandleGovernanceStats returns per-agent governance statistics
func (h *ProxyHandler) HandleGovernanceStats(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	stats, _ := h.AuditStore.GetGovernanceStats(customerID)
	if stats == nil {
		stats = []audit.GovernanceStats{}
	}
	json.NewEncoder(w).Encode(stats)
}

// HandleVolume returns daily decision volume over the requested time window.
// Same workspace-scoping behaviour as HandleKPIs above.
func (h *ProxyHandler) HandleVolume(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	w.Header().Set("Content-Type", "application/json")

	daysStr := r.URL.Query().Get("days")
	days := 7
	if daysStr != "" {
		fmt.Sscanf(daysStr, "%d", &days)
	}

	workspaceID := ""
	if kind := r.Header.Get("X-Workspace-Kind"); kind == "sandbox" || kind == "prod" {
		workspaceID = h.CustomerStore.WorkspaceID(customerID, kind)
	}

	volume, _ := h.AuditStore.GetDecisionVolume(customerID, workspaceID, days)
	json.NewEncoder(w).Encode(volume)
}
