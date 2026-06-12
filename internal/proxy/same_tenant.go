package proxy

// Shared cross-tenant boundary (execution-verification-v1.md §3).
//
// The single place that answers "does this decision belong to this customer?".
// The execution-verification reconciler uses it to reject a smuggled
// X-Kernel-Decision-Id that points at another tenant's decision; the parked A2A
// delegation validator will reuse the identical check when it revives. Keeping
// it in one helper means the cross-tenant boundary is enforced one way, in one
// place, and audited one way.

import "github.com/onkernel/kernel/internal/audit"

// decisionBelongsToCustomer looks up a decision audit row by id and reports
// whether it belongs to the authenticated customer. ok=false for an unknown id
// OR a different tenant's id — the two are indistinguishable to the caller, so a
// probe can't tell "no such decision" from "another customer's decision".
func (h *ProxyHandler) decisionBelongsToCustomer(decisionID, customerID string) (audit.AuditEntry, bool) {
	if h.AuditStore == nil || decisionID == "" || customerID == "" {
		return audit.AuditEntry{}, false
	}
	row, ok := h.AuditStore.GetByID(decisionID)
	if !ok || row.CustomerID != customerID {
		return audit.AuditEntry{}, false
	}
	return row, true
}
