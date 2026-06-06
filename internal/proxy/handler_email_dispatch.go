package proxy

import (
	"context"
	"log/slog"

	"github.com/onkernel/kernel/internal/email"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/notification"
)

// Sprint 03 §2 — small wrappers that turn an in-handler event into an email
// fan-out to the right recipient set. Kept in a separate file so the hot-path
// handlers (handler_agent_action.go, handler_approval.go) stay readable and
// the email surface is co-located with its safety rules.
//
// Each method:
//   1. Looks up the recipient list (customer admins via CustomerStore).
//   2. Sprint 03 §5 — filters recipients per notification_preferences.
//      Every admin's email is checked individually against the user's
//      (event_type, channel=email) row; default-on when no row exists.
//   3. Builds the already-redacted payload — NEVER raw params/secrets.
//   4. Calls Dispatcher.Send*, which is itself async (fire-and-forget).
//
// Errors are logged and dropped: the trigger site has already returned the
// HTTP response by the time we get here on the async path; failing the email
// must not retroactively fail the request.

// allowedEmailRecipients filters the customer's active admins down to those
// who have email enabled for the given event. The pref check is best-effort
// — fail-open (resolver returns true on DB error) so a notification_
// preferences outage doesn't silently swallow security alerts.
//
// PSE gate: tamper_detected always returns true from the resolver
// regardless of stored pref. The floor lives in notification.ShouldSend,
// not here — that way every dispatch path inherits it.
func (h *ProxyHandler) allowedEmailRecipients(ctx context.Context, customerID string, event notification.EventType) []string {
	admins, err := h.CustomerStore.ListActiveAdmins(customerID)
	if err != nil {
		slog.Warn("allowedEmailRecipients: list admins failed",
			"customer", customerID, "err", err)
		return nil
	}
	out := make([]string, 0, len(admins))
	for _, a := range admins {
		if a.Email == "" {
			continue
		}
		if h.NotifPrefs.ShouldSend(ctx, a.ID, event, notification.ChannelEmail) {
			out = append(out, a.Email)
			continue
		}
		slog.Info("email dispatch suppressed by user pref",
			"user", a.ID, "event", event, "channel", "email")
	}
	return out
}

// emailHITLPending fans out a hitl_pending email to every active admin of
// the customer who has email enabled for the event. Safe to call with a
// nil dispatcher (defensive — BuildProxyHandler always wires one) or an
// empty admin list.
func (h *ProxyHandler) emailHITLPending(ctx context.Context, customerID, approvalID string, r *governance.Rationale) {
	if h.EmailDispatcher == nil {
		return
	}
	recipients := h.allowedEmailRecipients(ctx, customerID, notification.EventHITLPending)
	if len(recipients) == 0 {
		slog.Info("emailHITLPending: no admins want email for this event",
			"customer", customerID, "approval", approvalID)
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
	h.EmailDispatcher.SendHITLPending(ctx, customerID, approvalID, rat, recipients)
}

// emailHITLResolved fans out a hitl_resolved email to the customer's
// admins who have email enabled for that event.
//
// Interpretation note: the spec calls this "to original requester", but a
// pending_approval is created by an AGENT, which has no email of its own.
// The most sensible mapping is the agent's customer's admin team — they
// own the agent and are the humans accountable for the resolution. Each
// admin's pref is consulted independently.
func (h *ProxyHandler) emailHITLResolved(ctx context.Context, customerID, approvalID, decision, reason string) {
	if h.EmailDispatcher == nil {
		return
	}
	recipients := h.allowedEmailRecipients(ctx, customerID, notification.EventHITLResolved)
	if len(recipients) == 0 {
		return
	}
	h.EmailDispatcher.SendHITLResolved(ctx, customerID, approvalID, decision, reason, recipients)
}
