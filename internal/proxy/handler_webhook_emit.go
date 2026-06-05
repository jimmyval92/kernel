package proxy

// Sprint 03 §4 — small adapter for the trigger-site wires. Each EmitEvent
// call below is appended AFTER the existing audit.Log in its trigger site;
// the core handler logic is untouched (PSE+QA gate on those code paths).

import (
	"context"

	"github.com/onkernel/kernel/internal/webhook"
)

// emitWebhook is a nil-safe shorthand the trigger sites call. Webhooks are
// best-effort by design — a missing dispatcher (e.g. in a test stack that
// doesn't bother) is silent rather than a panic. The actual fan-out is
// itself async inside Dispatcher.EmitEvent.
func (h *ProxyHandler) emitWebhook(ctx context.Context, customerID string, eventType webhook.EventType, payload interface{}) {
	if h == nil || h.WebhookDispatcher == nil || customerID == "" {
		return
	}
	h.WebhookDispatcher.EmitEvent(ctx, customerID, eventType, payload)
}
