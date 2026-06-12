package proxy

// Internal admin endpoints — used by Jimmy + Hugo via the /admin dashboard to
// activate / block customers and to override the per-customer hard action
// ceiling (pricing spec §1.4 mitigation). Gated by an env-var allowlist of
// admin email addresses; no role machinery in the DB yet (the customer-side
// admin role is a separate concept for that customer's own users).
//
// Every admin action emits an audit_events row with decision_source=admin and
// approver=<admin_email>. That's how Hugo can audit me (and vice versa).

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/onkernel/kernel/internal/webhook"

	"github.com/onkernel/kernel/internal/audit"
)

// adminAllowlist returns the set of email addresses authorised to call the
// /api/admin/* endpoints. KERNEL_ADMIN_EMAILS is a comma-separated list. If
// the env var is empty, NO ONE is admin — the endpoints reject everything.
// This is a "fail closed" default so a misconfigured deploy doesn't open the
// admin surface to anyone with a valid JWT.
func adminAllowlist() map[string]struct{} {
	raw := os.Getenv("KERNEL_ADMIN_EMAILS")
	out := map[string]struct{}{}
	if raw == "" {
		return out
	}
	for _, e := range strings.Split(raw, ",") {
		e = strings.TrimSpace(strings.ToLower(e))
		if e != "" {
			out[e] = struct{}{}
		}
	}
	return out
}

// requireAdmin gates an admin handler: extracts JWT claims, confirms the
// caller's email is on the allowlist. Returns the admin's email + true on
// success, "" + false on denial (with the response already written).
func (h *ProxyHandler) requireAdmin(w http.ResponseWriter, r *http.Request) (string, bool) {
	claims, ok := h.requireJWT(w, r)
	if !ok {
		return "", false
	}
	allow := adminAllowlist()
	if len(allow) == 0 {
		http.Error(w, "Admin endpoints disabled (KERNEL_ADMIN_EMAILS not set)", http.StatusForbidden)
		return "", false
	}
	// Claims carry email under the user we identify against; need lower-cased compare.
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if _, in := allow[email]; !in {
		audit.Log(audit.AuditEntry{
			Event:          audit.EventTokenDenied,
			Result:         fmt.Sprintf("admin endpoint refused for non-admin %s", email),
			DecisionSource: "admin_gate",
			Approver:       email,
			Tags:           []string{"admin", "denied"},
		})
		http.Error(w, "Not an admin", http.StatusForbidden)
		return "", false
	}
	return email, true
}

// adminTargetCustomerID extracts the {id} from /api/admin/customers/{id}/<verb>.
func adminTargetCustomerID(r *http.Request) string {
	// Expected: /api/admin/customers/<id>/<verb>
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/admin/customers/"), "/")
	if len(parts) < 1 {
		return ""
	}
	return parts[0]
}

// HandleAdminActivate — POST /api/admin/customers/{id}/activate
//
// Flips active=true on the customer + records who activated when. Optional
// body: `{"notes": "..."}`. Hook: triggers per-customer sandbox seeder once
// the seeder ships in D13 (TODO inline below).
func (h *ProxyHandler) HandleAdminActivate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	customerID := adminTargetCustomerID(r)
	if customerID == "" {
		http.Error(w, "Customer ID required in URL", http.StatusBadRequest)
		return
	}
	if _, err := h.CustomerStore.GetCustomer(customerID); err != nil {
		http.Error(w, "Customer not found: "+customerID, http.StatusNotFound)
		return
	}
	if err := h.CustomerStore.SetActive(customerID, admin, true); err != nil {
		http.Error(w, "Failed to activate: "+err.Error(), http.StatusInternalServerError)
		return
	}
	audit.Log(audit.AuditEntry{
		Event:          audit.EventAgentCreated, // re-using config event constant; specific admin event TBD
		CustomerID:     customerID,
		Action:         "admin_activate",
		Result:         fmt.Sprintf("customer %s activated by %s", customerID, admin),
		DecisionSource: "admin",
		Approver:       admin,
		Tags:           []string{"admin", "activate"},
	})
	slog.Info("admin activated customer", "customer_id", customerID, "admin", admin)

	// Sprint 03 §4 — emit customer.activated.
	h.emitWebhook(r.Context(), customerID, webhook.EventCustomerActivated, map[string]interface{}{
		"customer_id":  customerID,
		"activated_by": admin,
		"activated_at": time.Now().UTC().Format(time.RFC3339),
	})

	// Admin activate is intentionally PURE — it ONLY flips active=true. No
	// sandbox seeding, no data injection, no side effects beyond the flag
	// + audit row above. Sandbox seeding was removed from this path on
	// 2026-05-27 along with the parallel /register seed call: we decided
	// empty-sandbox is the right default so onboarding is visible end-to-
	// end (customer registers, logs in to nothing, fills it themselves).
	// Customers who want pre-baked demo data run `make seed-sandbox-customer`
	// (operator mode) or call the still-exported customer.SeedSandbox helper.

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":      "activated",
		"customer_id": customerID,
		"by":          admin,
	})
}

// HandleAdminExecVerify — POST /api/admin/customers/{id}/exec-verify
//
// Flips the GOV-V-01 execution-verification add-on flag. Body: {"enabled": bool}.
// Hugo's break-glass path until Sprint 05 ships Stripe metered billing: sign the
// Pro add-on contract → flip the flag → customer's egress reconciliation
// unlocks within the session (the gate reads the flag per-request). Same
// KERNEL_ADMIN_EMAILS allowlist + audit pattern as action_ceiling_override.
func (h *ProxyHandler) HandleAdminExecVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	customerID := adminTargetCustomerID(r)
	if customerID == "" {
		http.Error(w, "Customer ID required in URL", http.StatusBadRequest)
		return
	}
	if _, err := h.CustomerStore.GetCustomer(customerID); err != nil {
		http.Error(w, "Customer not found: "+customerID, http.StatusNotFound)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "Bad request: expected {\"enabled\": true|false}", http.StatusBadRequest)
		return
	}
	if err := h.CustomerStore.SetExecutionVerificationEnabled(customerID, body.Enabled); err != nil {
		http.Error(w, "Failed to set execution verification flag: "+err.Error(), http.StatusInternalServerError)
		return
	}
	audit.Log(audit.AuditEntry{
		Event:          audit.EventControlUpdate,
		CustomerID:     customerID,
		Action:         "admin_exec_verify",
		Result:         fmt.Sprintf("execution_verification_enabled=%t for customer %s by %s", body.Enabled, customerID, admin),
		DecisionSource: "admin",
		Approver:       admin,
		Tags:           []string{"admin", "execution_verification"},
	})
	slog.Info("admin set execution verification", "customer_id", customerID, "enabled", body.Enabled, "admin", admin)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":                         "ok",
		"customer_id":                    customerID,
		"execution_verification_enabled": body.Enabled,
		"by":                             admin,
	})
}

// HandleAdminBlock — POST /api/admin/customers/{id}/block
//
// Sets blocked=true. The proxy fast-fails blocked customers' requests in
// HandleAgentAction / HandleTokenExchange before any other check.
func (h *ProxyHandler) HandleAdminBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	customerID := adminTargetCustomerID(r)
	if customerID == "" {
		http.Error(w, "Customer ID required in URL", http.StatusBadRequest)
		return
	}
	if _, err := h.CustomerStore.GetCustomer(customerID); err != nil {
		http.Error(w, "Customer not found: "+customerID, http.StatusNotFound)
		return
	}
	if err := h.CustomerStore.SetBlocked(customerID, admin, true); err != nil {
		http.Error(w, "Failed to block: "+err.Error(), http.StatusInternalServerError)
		return
	}
	audit.Log(audit.AuditEntry{
		Event:          audit.EventRejected,
		CustomerID:     customerID,
		Action:         "admin_block",
		Result:         fmt.Sprintf("customer %s blocked by %s", customerID, admin),
		DecisionSource: "admin",
		Approver:       admin,
		Tags:           []string{"admin", "block"},
	})
	slog.Warn("admin blocked customer", "customer_id", customerID, "admin", admin)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":      "blocked",
		"customer_id": customerID,
		"by":          admin,
	})
}

// HandleAdminCeilingOverride — POST /api/admin/customers/{id}/ceiling
// body: `{"ceiling": 250000}` (0 clears the override)
//
// Per pricing spec §1.4: lift the Pro hard ceiling for a specific customer
// before they hit the wall while an Enterprise contract is in flight. Avoids
// the "deal-lost-because-of-quota" failure mode.
func (h *ProxyHandler) HandleAdminCeilingOverride(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	admin, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	customerID := adminTargetCustomerID(r)
	if customerID == "" {
		http.Error(w, "Customer ID required in URL", http.StatusBadRequest)
		return
	}
	var req struct {
		Ceiling int `json:"ceiling"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid body", http.StatusBadRequest)
		return
	}
	if _, err := h.CustomerStore.GetCustomer(customerID); err != nil {
		http.Error(w, "Customer not found: "+customerID, http.StatusNotFound)
		return
	}
	if err := h.CustomerStore.SetActionCeilingOverride(customerID, req.Ceiling); err != nil {
		http.Error(w, "Failed to update ceiling: "+err.Error(), http.StatusInternalServerError)
		return
	}
	audit.Log(audit.AuditEntry{
		Event:          audit.EventAgentCreated, // generic config event; dedicated admin event TBD
		CustomerID:     customerID,
		Action:         "admin_ceiling_override",
		Result:         fmt.Sprintf("ceiling override set to %d by %s", req.Ceiling, admin),
		DecisionSource: "admin",
		Approver:       admin,
		Tags:           []string{"admin", "ceiling_override"},
	})
	slog.Info("admin set ceiling override", "customer_id", customerID, "ceiling", req.Ceiling, "admin", admin)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":      "ceiling_override_set",
		"customer_id": customerID,
		"ceiling":     req.Ceiling,
		"by":          admin,
	})
}

// HandleAdminListCustomers — GET /api/admin/customers
//
// The admin dashboard's table view. Returns every customer; no pagination
// yet (we're at <500 customers realistically for a long time). Includes
// active/blocked/notes/activated_at/activated_by so the UI can render the
// full lifecycle column.
func (h *ProxyHandler) HandleAdminListCustomers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}
	customers, err := h.CustomerStore.ListCustomers()
	if err != nil {
		http.Error(w, "Failed to list: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"customers": customers,
	})
}

// HandleAdminListAudit — GET /api/admin/audit?approver=<email>&since=<RFC3339>&limit=<N>
//
// Cross-customer admin-action history. The standard /api/audit filters by
// the JWT's customer_id which doesn't work for admin events because they're
// logged against the affected customer, not the admin who acted. This
// endpoint walks all customers and returns rows where decision_source='admin'.
//
// Query params:
//   - approver: optional email. Empty → all admins.
//   - since: optional RFC3339 lower bound. Empty → last 30 days.
//   - limit: optional int, clamped to [1, 500], defaults to 100.
//
// SSE-frontend consumes this for the /admin "Admin actions" panel — replaces
// the previous session-only view with full cross-session history.
func (h *ProxyHandler) HandleAdminListAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := h.requireAdmin(w, r); !ok {
		return
	}

	approver := strings.TrimSpace(r.URL.Query().Get("approver"))

	since := time.Now().AddDate(0, 0, -30)
	if s := strings.TrimSpace(r.URL.Query().Get("since")); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			since = t
		} else {
			http.Error(w, "Invalid `since` (expected RFC3339)", http.StatusBadRequest)
			return
		}
	}

	limit := 100
	if l := strings.TrimSpace(r.URL.Query().Get("limit")); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}

	entries, err := h.AuditStore.ListAdminAudit(approver, since, limit)
	if err != nil {
		slog.Error("HandleAdminListAudit: ListAdminAudit failed", "error", err)
		http.Error(w, "Failed to list admin audit", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"entries": entries,
		"filter": map[string]interface{}{
			"approver": approver,
			"since":    since.Format(time.RFC3339),
			"limit":    limit,
		},
	})
}
