package proxy

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"

	"github.com/google/uuid"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/customer"
)

var validTargetName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)

func (h *ProxyHandler) HandleUpsertTarget(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		Name          string `json:"name"`
		URL           string `json:"url"`
		WebhookSecret string `json:"webhook_secret,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	if !validTargetName.MatchString(req.Name) {
		http.Error(w, "Invalid target name: must be 1-100 alphanumeric, hyphens or underscores", http.StatusBadRequest)
		return
	}

	u, err := url.ParseRequestURI(req.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		http.Error(w, "Invalid URL: must be http or https", http.StatusBadRequest)
		return
	}

	// Plan enforcement: target count cap. Only enforce on creation (not on
	// upsert/update) — the existing-name path returns the same target via the
	// UPSERT's ON CONFLICT and doesn't grow the count.
	existing, _ := h.CustomerStore.GetTarget(customerID, req.Name)
	if existing == nil {
		cust, custErr := h.CustomerStore.GetCustomer(customerID)
		if custErr == nil {
			limits := h.PlanManager.LimitsFor(cust.PlanTier)
			if limits.MaxWebhookTargets > 0 {
				existingTargets, _ := h.CustomerStore.ListTargets(customerID)
				if len(existingTargets) >= limits.MaxWebhookTargets {
					audit.Log(audit.AuditEntry{
						Event: audit.EventPlanLimitExceeded, CustomerID: customerID,
						Result: "webhook target cap hit on " + string(cust.PlanTier) + " tier",
						Tags:   []string{"plan_limit", "targets", string(cust.PlanTier)},
					})
					WritePlanCountLimit(w, LimitTargets, cust.PlanTier, len(existingTargets), limits.MaxWebhookTargets)
					return
				}
			}
		}
	}

	// Workspace context: default to the customer's prod workspace until the
	// dashboard workspace switcher lands and starts sending X-Workspace-Kind.
	workspaceKind := r.Header.Get("X-Workspace-Kind")
	if workspaceKind == "" {
		workspaceKind = "prod"
	}
	t := customer.Target{
		ID:            uuid.New().String(),
		CustomerID:    customerID,
		WorkspaceID:   h.CustomerStore.WorkspaceID(customerID, workspaceKind),
		Name:          req.Name,
		URL:           req.URL,
		WebhookSecret: req.WebhookSecret,
	}
	if err := h.CustomerStore.UpsertTarget(t); err != nil {
		http.Error(w, "Failed to save target", http.StatusInternalServerError)
		return
	}

	audit.Log(audit.AuditEntry{
		Event:      "target_registered",
		CustomerID: customerID,
		Result:     "target: " + req.Name,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":   t.ID,
		"name": t.Name,
		"url":  t.URL,
	})
}

func (h *ProxyHandler) HandleListTargets(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	targets, err := h.CustomerStore.ListTargets(customerID)
	if err != nil {
		http.Error(w, "Failed to list targets", http.StatusInternalServerError)
		return
	}

	type safeTarget struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		URL       string `json:"url"`
		HasSecret bool   `json:"has_secret"`
		CreatedAt string `json:"created_at"`
	}

	out := make([]safeTarget, 0, len(targets))
	for _, t := range targets {
		out = append(out, safeTarget{
			ID:        t.ID,
			Name:      t.Name,
			URL:       t.URL,
			HasSecret: t.WebhookSecret != "",
			CreatedAt: t.CreatedAt.Format("2006-01-02T15:04:05Z"),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (h *ProxyHandler) HandleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	customerID, _ := r.Context().Value(auth.CustomerIDKey).(string)
	if customerID == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		http.Error(w, "Bad request: missing name", http.StatusBadRequest)
		return
	}

	if err := h.CustomerStore.DeleteTarget(customerID, req.Name); err != nil {
		http.Error(w, "Failed to delete target", http.StatusInternalServerError)
		return
	}

	audit.Log(audit.AuditEntry{
		Event:      "target_deleted",
		CustomerID: customerID,
		Result:     "target: " + req.Name,
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "name": req.Name})
}
