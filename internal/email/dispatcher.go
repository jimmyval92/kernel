// Package email is the transactional-email surface for Sprint 03 §2 / ADR-0007.
//
// Six P0 event types — verification, password reset, HITL pending, HITL
// resolved, new-device login, and TAMPER DETECTED — fan out through a single
// `Dispatcher` interface so a future provider migration (Postmark → Mailgun
// EU, say) touches one file, not 30 trigger sites.
//
// Three core safety properties enforced here:
//
//  1. **Async, fire-and-forget.** Every Send* method spawns a goroutine
//     internally; the caller never blocks the HTTP handler on Postmark
//     latency, on a 5xx retry, or on a transient network blip.
//  2. **Audited.** Every send attempt — success, failure, or "skipped because
//     no provider configured" — writes a row to `email_log`. Deliverability
//     is honestly auditable. A silent skip is never the result.
//  3. **No raw secrets/PII in template bodies.** Templates accept only the
//     redacted hint (`rationale.MatchedHint`) that ADR-0002 already produced,
//     never the raw matched value. ADR-0007 makes this an explicit acceptance
//     gate; we enforce it here by passing only safe fields into the template
//     data structs.
//
// Provider selection: the production wiring calls NewPostmarkDispatcher with
// the value of POSTMARK_SERVER_TOKEN. If the env var is empty (local dev,
// integration tests that don't care about email), call NewLogDispatcher
// instead — it persists email_log rows with status="skipped" so tests can
// still observe that the dispatch path fired.
package email

import (
	"context"
	"time"
)

// EventType is the discriminator persisted in `email_log.event_type`. New
// event types must be added BOTH here and in the dispatcher schema doc
// (migration 000034 column comment) so the audit values stay greppable.
type EventType string

const (
	EventVerification    EventType = "verification"
	EventPasswordReset   EventType = "password_reset"
	EventHITLPending     EventType = "hitl_pending"
	EventHITLResolved    EventType = "hitl_resolved"
	EventNewDeviceLogin  EventType = "new_device_login"
	EventTamperDetected  EventType = "tamper_detected"
)

// HITLRationale is the minimal already-redacted shape we surface in
// HITL-pending bodies. We deliberately do NOT accept *governance.Rationale
// here — that would let a caller hand us the *unredacted* MatchedHint of a
// future field. Forcing the call site to pass these three exact fields keeps
// the "raw secret/PII never reaches Postmark" invariant local and obvious.
type HITLRationale struct {
	ControlID    string // e.g. "GOV-D-02"
	Layer        string // "scanner" | "policy" | "intent" | "control"
	MatchedHint  string // ALREADY REDACTED (governance.Redact output) or empty
}

// Dispatcher is the public surface every trigger site calls. Each method is
// async — it returns immediately; the goroutine handles provider RPC + email_log.
type Dispatcher interface {
	SendVerification(ctx context.Context, userEmail, verifyToken string)
	SendPasswordReset(ctx context.Context, userEmail, resetToken string)
	SendHITLPending(ctx context.Context, customerID, approvalID string, rationale HITLRationale, recipients []string)
	SendHITLResolved(ctx context.Context, customerID, approvalID, decision, reason string, recipients []string)
	// SendNewDeviceLogin fires when HandleLogin detects a fresh
	// (user, device-fingerprint) pair. The CALLER must pre-redact ipHint
	// to the "192.x.x.42" form (see auth.RedactIPForEmail) — the
	// dispatcher does NOT redact, and the template does NOT bind any
	// raw signals. deviceFingerprint is logged for forensic trail and
	// is never written into the email body.
	SendNewDeviceLogin(ctx context.Context, userEmail, deviceFingerprint, ipHint string, when time.Time)
	SendTamperDetected(ctx context.Context, customerID string, badChainSeq int64, expectedHashHex, storedHashHex string, recipients []string)
}

// EmailLog is the persistence interface a Dispatcher uses to record every
// attempt. The concrete impl is `email.PgLogStore` (Postgres-backed). Tests
// inject an in-memory recorder so the row-per-attempt assertion is trivial.
type EmailLog interface {
	Insert(row LogRow) error
}

// LogRow mirrors the `email_log` table 1:1.
type LogRow struct {
	ID                string
	CustomerID        string
	UserID            string
	EventType         EventType
	Recipient         string
	Status            string // "sent" | "failed" | "skipped"
	SentAt            *time.Time
	ErrorText         string
	PostmarkMessageID string
}
