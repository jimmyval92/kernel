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
//
// Sprint 03 §5 note — the per-user "webhook channel" preference is NOT
// consulted here. §4 outbound webhooks are CUSTOMER-ENDPOINT-scoped: a
// customer registers URL+secret pairs and subscribes them to event types
// at the endpoint level, not per-user. There is no "send to user X via
// webhook" semantic to gate. The notification_preferences "webhook"
// channel applies to the LEGACY customer webhook (cust.WebhookURL) only,
// which IS gated in handler_slack_dispatch.go.
//
// When per-user outbound-webhook routing lands (e.g., per-admin webhook
// destinations, or webhook payloads filtered by recipient), this
// function becomes the right place to consult the resolver. Until then,
// the §4 webhook system stays orthogonal to §5 preferences.
func (h *ProxyHandler) emitWebhook(ctx context.Context, customerID string, eventType webhook.EventType, payload interface{}) {
	if h == nil || h.WebhookDispatcher == nil || customerID == "" {
		return
	}
	h.WebhookDispatcher.EmitEvent(ctx, customerID, eventType, payload)
}
