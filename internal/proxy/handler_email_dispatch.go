package proxy

import (
	"context"
	"log/slog"

	"github.com/onkernel/kernel/internal/email"
	"github.com/onkernel/kernel/internal/governance"
)

// Sprint 03 §2 — small wrappers that turn an in-handler event into an email
// fan-out to the right recipient set. Kept in a separate file so the hot-path
// handlers (handler_agent_action.go, handler_approval.go) stay readable and
// the email surface is co-located with its safety rules.
//
// Each method:
//   1. Looks up the recipient list (customer admins via CustomerStore).
//   2. Builds the already-redacted payload — NEVER raw params/secrets.
//   3. Calls Dispatcher.Send*, which is itself async (fire-and-forget).
//
// Errors are logged and dropped: the trigger site has already returned the
// HTTP response by the time we get here on the async path; failing the email
// must not retroactively fail the request.

// emailHITLPending fans out a hitl_pending email to every active admin of the
// customer that owns the agent. Safe to call with a nil dispatcher (defensive
// — BuildProxyHandler always wires one) or an empty admin list (logged).
func (h *ProxyHandler) emailHITLPending(ctx context.Context, customerID, approvalID string, r *governance.Rationale) {
	if h.EmailDispatcher == nil {
		return
	}
	admins, err := h.CustomerStore.ListAdminEmails(customerID)
	if err != nil {
		slog.Warn("emailHITLPending: list admins failed", "customer", customerID, "err", err)
		return
	}
	if len(admins) == 0 {
		slog.Info("emailHITLPending: no active admins to notify", "customer", customerID, "approval", approvalID)
		return
	}
	rat := email.HITLRationale{}
	if r != nil {
		rat.ControlID = r.ControlID
		rat.Layer = r.Layer
		// MatchedHint is ALREADY REDACTED by governance.Redact at write time;
		// see ADR-0002 + lessons.md. Pass through verbatim.
		rat.MatchedHint = r.MatchedHint
	}
	h.EmailDispatcher.SendHITLPending(ctx, customerID, approvalID, rat, admins)
}

// emailHITLResolved fans out a hitl_resolved email to the customer's admins.
//
// Interpretation note: the spec calls this "to original requester", but a
// pending_approval is created by an AGENT, which has no email of its own.
// The most sensible mapping is the agent's customer's admin team — they own
// the agent and are the humans accountable for the resolution.
func (h *ProxyHandler) emailHITLResolved(ctx context.Context, customerID, approvalID, decision, reason string) {
	if h.EmailDispatcher == nil {
		return
	}
	admins, err := h.CustomerStore.ListAdminEmails(customerID)
	if err != nil {
		slog.Warn("emailHITLResolved: list admins failed", "customer", customerID, "err", err)
		return
	}
	if len(admins) == 0 {
		return
	}
	h.EmailDispatcher.SendHITLResolved(ctx, customerID, approvalID, decision, reason, admins)
}
