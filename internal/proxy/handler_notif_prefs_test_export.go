//go:build integration

package proxy

import (
	"context"

	"github.com/onkernel/kernel/internal/governance"
)

// EmailHITLPendingForTest is a build-tag=integration shim exposing the
// unexported emailHITLPending helper for §5 notification-preferences
// dispatch tests. The integration build tag keeps this method off the
// production binary's symbol table entirely.
//
// The test calls this to drive the email fan-out path (including the
// notification_preferences gate) without standing up a full HITL
// escalation flow. Production code MUST NOT depend on this — it is a
// test seam, not an API.
func (h *ProxyHandler) EmailHITLPendingForTest(ctx context.Context, customerID, approvalID string, r *governance.Rationale) {
	h.emailHITLPending(ctx, customerID, approvalID, r)
}
