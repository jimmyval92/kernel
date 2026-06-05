// Package webhook implements Sprint 03 §4 — customer-configurable outbound
// webhooks. Customers register URL+secret pairs subscribed to one or more
// event types; Kernel POSTs HMAC-SHA256-signed JSON bodies to those URLs
// when the underlying trigger sites fire. The asynchronous worker handles
// retry / backoff so the trigger HTTP handlers never block on customer
// network latency.
//
// Three safety properties shape every part of this package:
//
//  1. Tenant scoping is a write-time invariant. EmitEvent always looks up
//     endpoints by the SAME customerID the trigger site supplies; cross-
//     tenant leakage is structurally impossible because we never join across
//     customer boundaries (TestWebhookDelivery_HitsAllCustomerEndpoints_
//     NotOthers pins this).
//
//  2. Secrets at rest are sealed with the existing crypto.SecretEncrypter
//     (KERNEL_INTEGRATIONS_KEY, AES-256-GCM). The plaintext leaves the
//     package twice and only twice: once on the create-endpoint response
//     (returned ONCE; never re-fetchable), and once at sign time inside the
//     worker (decrypted, HMAC'd, garbage-collected).
//
//  3. Failure mode is fail-soft per ADR-0007 lineage — a 4xx on the customer
//     side is "stop retrying" (their URL is broken; not our retry problem),
//     a 5xx/network/timeout is "retry with exponential backoff up to 5
//     total attempts." After exhaustion we mark failed_permanently_at and
//     surface the failure via GET /api/webhooks/{id}/deliveries.
package webhook

import (
	"time"
)

// EventType is the discriminator persisted in webhook_deliveries.event_type
// and surfaced to customers via the X-Kernel-Event header. The set is the 6
// v1 events from sprint-03 §4 — extend HERE when adding a new event so the
// allowlist + the trigger-site call site stay in lockstep.
type EventType string

const (
	EventCustomerRegistered EventType = "customer.registered"
	EventCustomerActivated  EventType = "customer.activated"
	EventAgentRegistered    EventType = "agent.registered"
	EventHITLRequested      EventType = "hitl.requested"
	EventHITLResolved       EventType = "hitl.resolved"
	EventPolicyAttached     EventType = "policy.attached"
)

// AllEventTypes is the full v1 allowlist. Used by the create-endpoint
// validator so a typo in the `enabled_event_types` body field surfaces as
// 400 instead of being silently saved + never matched.
var AllEventTypes = []EventType{
	EventCustomerRegistered,
	EventCustomerActivated,
	EventAgentRegistered,
	EventHITLRequested,
	EventHITLResolved,
	EventPolicyAttached,
}

// IsValidEventType reports whether s is one of the v1 event types.
func IsValidEventType(s string) bool {
	for _, e := range AllEventTypes {
		if string(e) == s {
			return true
		}
	}
	return false
}

// Endpoint is the customer-facing config row, with secret_encrypted left as
// a *byte* slice — never decrypted into a struct field. Decryption happens
// only inside the worker at sign time.
type Endpoint struct {
	ID                 string
	CustomerID         string
	URL                string
	SecretEncrypted    []byte
	EnabledEventTypes  []string
	Enabled            bool
	CreatedAt          time.Time
}

// Delivery is one attempt-history row. The worker UPDATEs attempt_count +
// last_* on each retry; either delivered_at or failed_permanently_at being
// non-NULL means the row is terminal and the worker skips it.
type Delivery struct {
	ID                  string
	EndpointID          string
	EventType           string
	EventID             string
	Payload             []byte // raw JSONB bytes
	AttemptCount        int
	LastAttemptAt       *time.Time
	LastResponseStatus  *int
	LastResponseBody    string
	DeliveredAt         *time.Time
	FailedPermanentlyAt *time.Time
	CreatedAt           time.Time
}

// IsTerminal returns true when the worker should skip this row forever.
func (d Delivery) IsTerminal() bool {
	return d.DeliveredAt != nil || d.FailedPermanentlyAt != nil
}

// backoffSchedule is the per-attempt wait per Sprint 03 §4 acceptance:
// 1s, 5s, 30s, 5min, 1hr — 5 attempts total. attemptCount is the number of
// attempts ALREADY MADE; the schedule returns how long to wait before
// attempt N+1. After 5 attempts the worker marks failed_permanently_at.
func backoffSchedule(attemptCount int) time.Duration {
	switch attemptCount {
	case 0:
		return 0 // fire immediately on enqueue
	case 1:
		return 1 * time.Second
	case 2:
		return 5 * time.Second
	case 3:
		return 30 * time.Second
	case 4:
		return 5 * time.Minute
	default:
		return 1 * time.Hour
	}
}

// MaxAttempts is the hard ceiling — after this many attempts, the worker
// marks the delivery failed_permanently_at and stops retrying.
const MaxAttempts = 5

// MaxResponseBodyBytes caps how much of a customer's response body the
// worker stores in last_response_body. A chatty error page can easily be
// 100KB+; persisting more than this would balloon the table without
// debugging value.
const MaxResponseBodyBytes = 2048
