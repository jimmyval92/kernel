package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"

	"github.com/google/uuid"
)

// Dispatcher is the trigger-side surface: trigger handlers call EmitEvent
// after their existing audit.Log, and the dispatcher fans the event out to
// every enabled, subscribed endpoint for that customer. The HTTP delivery
// itself happens in the Worker (separate goroutine, retries, etc.).
//
// EmitEvent is async (spawns its own goroutine) so the trigger HTTP handler
// never blocks on the DB INSERT. Failure to enqueue is logged but never
// propagates — webhook delivery is observably best-effort by design, and
// the underlying audit row already exists.
type Dispatcher struct {
	store *PgStore
}

func NewDispatcher(store *PgStore) *Dispatcher { return &Dispatcher{store: store} }

// EmitEvent enqueues a delivery row for every enabled endpoint of the given
// customer that's subscribed to eventType. Returns immediately — the actual
// HTTP POSTs happen in the worker. payload is the typed event data; it's
// JSON-marshalled here and persisted as JSONB on each delivery row so the
// worker can re-sign deterministically on retry.
//
// CRITICAL: customerID MUST be the customer that owns the underlying
// resource (the agent for agent.registered, the customer being activated
// for customer.activated, etc.). Tenant scoping is a write-time invariant
// — the store's ListEnabledEndpointsForEvent strictly filters by this id.
func (d *Dispatcher) EmitEvent(_ context.Context, customerID string, eventType EventType, payload interface{}) {
	if d == nil || d.store == nil || customerID == "" {
		return
	}
	go d.emit(customerID, eventType, payload)
}

func (d *Dispatcher) emit(customerID string, eventType EventType, payload interface{}) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Error("webhook emit: marshal payload", "err", err, "event", eventType, "customer", customerID)
		return
	}
	endpoints, err := d.store.ListEnabledEndpointsForEvent(customerID, string(eventType))
	if err != nil {
		slog.Error("webhook emit: list endpoints", "err", err, "event", eventType, "customer", customerID)
		return
	}
	if len(endpoints) == 0 {
		// Not an error — customer has not configured a subscription for
		// this event type. Stay quiet so logs aren't flooded.
		return
	}
	eventID := uuid.New().String()
	for _, ep := range endpoints {
		if err := d.store.EnqueueDelivery(Delivery{
			ID:         uuid.New().String(),
			EndpointID: ep.ID,
			EventType:  string(eventType),
			EventID:    eventID,
			Payload:    body,
		}); err != nil {
			slog.Error("webhook emit: enqueue", "err", err, "endpoint", ep.ID, "event", eventType)
		}
	}
}

// signPayload returns the lowercase-hex HMAC-SHA256 of body, keyed by the
// customer's per-endpoint secret. The customer recomputes this against
// `<request body bytes>` and compares to the X-Kernel-Signature header
// (minus the `sha256=` prefix). Constant-time on the customer side via
// `hmac.equal` — see the Python receiver example in the test file.
func signPayload(body, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
