// Sprint 03 §5 — per-user notification preferences. Customers wanted "page
// me on Slack for tamper-detected, email me for HITL-pending, nothing on
// HITL-resolved." This file is the (user, event, channel) → enabled gate
// that every dispatch path consults before firing.
//
// Three load-bearing invariants:
//
//  1. **Default-on (opt-out, not opt-in).** A missing row means "send."
//     New users get every event on every wired channel until they
//     explicitly disable something. The opt-in alternative would silently
//     swallow security alerts for any user who hasn't opened the
//     preferences UI — unacceptable for a security product.
//
//  2. **Tamper-detected has a hardcoded floor.** ShouldSend returns true
//     for `tamper_detected` on email + slack regardless of what's stored
//     in notification_preferences. The row is still allowed to exist
//     (so the customer's UI shows the intent), but the resolver overrides
//     it at dispatch time. PSE gate.
//
//  3. **Tenant scoping is at the API layer.** This package never reads
//     user_id from anywhere except its own parameters; the handler ALWAYS
//     derives user_id from the JWT claim and never trusts the request
//     body. The store does no cross-user joins. Cross-tenant reads/writes
//     are structurally impossible from this layer.
package notification

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Channel is the discriminator for the 4 v1 channels. The values are the
// strings the schema CHECK constraint enforces; keeping them as a typed
// const set lets the resolver / handler reject malformed inputs at the
// Go boundary before hitting Postgres.
type Channel string

const (
	ChannelEmail   Channel = "email"
	ChannelSlack   Channel = "slack"
	ChannelWebhook Channel = "webhook"
	ChannelInApp   Channel = "in_app"
)

// AllChannels is the iteration order for the fan-out. Email first because
// it's the historical default; Slack/webhook next because they're already
// wired; in_app last because it's still v2 (the SSE bell is planned but
// not wired). Tests pin this order so any future swap is intentional.
var AllChannels = []Channel{ChannelEmail, ChannelSlack, ChannelWebhook, ChannelInApp}

// IsValidChannel reports whether s is one of the 4 v1 channels.
func IsValidChannel(s string) bool {
	for _, c := range AllChannels {
		if string(c) == s {
			return true
		}
	}
	return false
}

// EventType is the event-kind discriminator. Kept as `type` rather than a
// closed enum so trigger sites can add new events without touching this
// package — the resolver default-allows any unknown event (better than
// silently dropping a fresh alert).
type EventType string

const (
	EventHITLPending    EventType = "hitl_pending"
	EventHITLResolved   EventType = "hitl_resolved"
	EventTamperDetected EventType = "tamper_detected"
	EventNewDeviceLogin EventType = "new_device_login"
	EventPolicyAttached EventType = "policy_attached"
	EventAgentCreated   EventType = "agent_created"
)

// AllEventTypes is the v1 set the PUT endpoint exposes for "set every
// pref to X" bulk operations. Extending this list is safe — the store
// accepts any string up to 64 chars — but the matrix UI needs to know
// what to render, so anything that wants UI surfacing should land here.
var AllEventTypes = []EventType{
	EventHITLPending,
	EventHITLResolved,
	EventTamperDetected,
	EventNewDeviceLogin,
	EventPolicyAttached,
	EventAgentCreated,
}

// UnmuteableEvents is the set that bypasses stored prefs. ShouldSend
// returns true for these regardless of channel and regardless of the
// stored `enabled` value. The schema still accepts writes for these
// events (so the UI can render the user's intent), but the resolver
// floors them.
//
// Add to this list with extreme care — every entry is a "the customer
// cannot turn this off" promise.
var UnmuteableEvents = map[EventType]bool{
	EventTamperDetected: true,
}

// IsValidEventType reports whether s is in the v1 documented set. The
// store accepts any string the CHECK constraint passes; this helper is
// for handler validation only.
func IsValidEventType(s string) bool {
	for _, e := range AllEventTypes {
		if string(e) == s {
			return true
		}
	}
	return false
}

// Preference is the persistence shape. UpdatedAt is exposed so callers
// can render "last changed" in the UI; the store sets it on every UPSERT.
type Preference struct {
	ID        string
	UserID    string
	EventType EventType
	Channel   Channel
	Enabled   bool
	UpdatedAt time.Time
}

// PreferenceStore is the read/write surface the resolver + endpoint
// handler share. Pg-backed in production; tests inject an in-memory stub
// for the DispatchHonorsPrefs test that doesn't want a real DB.
type PreferenceStore interface {
	// ListForUser returns every stored preference row for one user.
	// Empty result is "no explicit prefs" — the resolver treats every
	// (event, channel) tuple as enabled.
	ListForUser(ctx context.Context, userID string) ([]Preference, error)
	// UpsertOne writes a single (user, event, channel) row. Returns the
	// persisted shape so the endpoint can echo it back to the FE.
	UpsertOne(ctx context.Context, userID string, eventType EventType, channel Channel, enabled bool) (Preference, error)
	// BulkUpsert writes many rows in one transaction. Used by the PUT
	// endpoint. The transaction guarantees an "all or nothing" semantic
	// — a partial write would leave the UI desynced from the store.
	BulkUpsert(ctx context.Context, userID string, prefs []PreferenceUpdate) error
}

// PreferenceUpdate is the input shape for BulkUpsert. The store treats it
// as a write-side struct; the handler accepts the same JSON shape on the
// PUT endpoint.
type PreferenceUpdate struct {
	EventType EventType `json:"event_type"`
	Channel   Channel   `json:"channel"`
	Enabled   bool      `json:"enabled"`
}

// PreferenceResolver is the read-side surface the dispatch paths call.
// ShouldSend is the only method that matters in the hot path; it must
// be safe to call concurrently and tolerant of an empty store.
type PreferenceResolver struct {
	store PreferenceStore
}

// NewPreferenceResolver wires the resolver. A nil store falls back to
// "default-on for everything" — useful for tests that don't want to
// stand up a notification_preferences table, and structurally identical
// to the production behavior for users who've never opened the prefs UI.
func NewPreferenceResolver(store PreferenceStore) *PreferenceResolver {
	return &PreferenceResolver{store: store}
}

// ShouldSend reports whether the given user should receive an event of
// the given type on the given channel. Decision precedence:
//
//   1. UnmuteableEvents floor: tamper_detected (and any future addition)
//      ALWAYS returns true. This is the PSE gate — the customer can write
//      `enabled=false` into the store, but the dispatcher won't honor it.
//   2. Missing store (nil resolver, nil store, or zero rows for this
//      user) → default-on. Opt-out model.
//   3. Stored row's `enabled` value.
//
// Lookup failures (a real DB error) FAIL OPEN — we send the event rather
// than silently swallow it. A swallowed security alert is the worse
// failure mode than a duplicate one.
func (r *PreferenceResolver) ShouldSend(ctx context.Context, userID string, eventType EventType, channel Channel) bool {
	// PSE gate: tamper-detected can NOT be disabled below the per-user
	// level. The floor lives here so EVERY dispatch path inherits it
	// without remembering to special-case the event type.
	if UnmuteableEvents[eventType] {
		return true
	}
	if r == nil || r.store == nil || userID == "" {
		return true
	}
	prefs, err := r.store.ListForUser(ctx, userID)
	if err != nil {
		// Fail-open: better to send a redundant email than to silently
		// swallow a real one. The DB error is also worth surfacing —
		// callers can log it themselves; this package stays quiet to
		// keep ShouldSend cheap in the hot path.
		return true
	}
	for _, p := range prefs {
		if p.EventType == eventType && p.Channel == channel {
			return p.Enabled
		}
	}
	// No explicit row → default-on.
	return true
}

// AnyAdminEnabled reports whether ANY user in the provided ID set has the
// given (event, channel) tuple enabled. Used by the customer-aggregated
// channels (Slack, outbound webhook) where a single message is
// broadcast to the whole admin team — the message goes out if at least
// one admin still wants it. If the list is empty, the answer is "send"
// (conservative: a customer with no admins is an edge case, not a
// silence-the-alert signal).
//
// Per-user channels (email, in_app) should use ShouldSend in a loop, NOT
// this method. The aggregation is correct only for channels where the
// dispatch is "one broadcast, not N personalised messages."
func (r *PreferenceResolver) AnyAdminEnabled(ctx context.Context, userIDs []string, eventType EventType, channel Channel) bool {
	if UnmuteableEvents[eventType] {
		return true
	}
	if len(userIDs) == 0 {
		return true
	}
	for _, uid := range userIDs {
		if r.ShouldSend(ctx, uid, eventType, channel) {
			return true
		}
	}
	return false
}

// --- Pg-backed store ------------------------------------------------------

// ErrPreferenceNotFound is returned by Get for an absent row. Distinct
// from sql.ErrNoRows so callers don't have to import database/sql.
var ErrPreferenceNotFound = errors.New("notification_preferences: no row for (user, event, channel)")

// PgPreferenceStore is the Postgres-backed PreferenceStore.
type PgPreferenceStore struct {
	db *sql.DB
}

// NewPgPreferenceStore wires the store. A nil DB is a programming error
// and will panic on first call rather than silently returning empty.
func NewPgPreferenceStore(db *sql.DB) *PgPreferenceStore {
	return &PgPreferenceStore{db: db}
}

// ListForUser returns every row for the user, sorted (event, channel) so
// the GET endpoint produces a stable display order across reads.
func (p *PgPreferenceStore) ListForUser(ctx context.Context, userID string) ([]Preference, error) {
	if userID == "" {
		return []Preference{}, nil
	}
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, user_id, event_type, channel, enabled, updated_at
		 FROM notification_preferences
		 WHERE user_id = $1
		 ORDER BY event_type, channel`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Preference{}
	for rows.Next() {
		var pref Preference
		if err := rows.Scan(&pref.ID, &pref.UserID, &pref.EventType, &pref.Channel, &pref.Enabled, &pref.UpdatedAt); err != nil {
			continue
		}
		out = append(out, pref)
	}
	return out, nil
}

// UpsertOne writes a single (user, event, channel) row. ON CONFLICT
// preserves the original ID + updated_at advances. Returns the persisted
// shape (including the auto-generated UUID for first-write rows).
func (p *PgPreferenceStore) UpsertOne(ctx context.Context, userID string, eventType EventType, channel Channel, enabled bool) (Preference, error) {
	var pref Preference
	err := p.db.QueryRowContext(ctx,
		`INSERT INTO notification_preferences (user_id, event_type, channel, enabled)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (user_id, event_type, channel) DO UPDATE
		   SET enabled = EXCLUDED.enabled,
		       updated_at = CURRENT_TIMESTAMP
		 RETURNING id, user_id, event_type, channel, enabled, updated_at`,
		userID, string(eventType), string(channel), enabled,
	).Scan(&pref.ID, &pref.UserID, &pref.EventType, &pref.Channel, &pref.Enabled, &pref.UpdatedAt)
	return pref, err
}

// BulkUpsert writes many prefs in one transaction. If any single row
// fails, the whole transaction rolls back — the customer sees either the
// full new matrix or no change at all, never a partial state.
func (p *PgPreferenceStore) BulkUpsert(ctx context.Context, userID string, prefs []PreferenceUpdate) error {
	if len(prefs) == 0 {
		return nil
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	// Rollback after a successful Commit is a no-op; on the error path it
	// undoes any partial inserts. Either way the return error is the same
	// one the user sees, so the close error here adds no information.
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO notification_preferences (user_id, event_type, channel, enabled)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (user_id, event_type, channel) DO UPDATE
		   SET enabled = EXCLUDED.enabled,
		       updated_at = CURRENT_TIMESTAMP`,
	)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, pref := range prefs {
		if _, err := stmt.ExecContext(ctx, userID, string(pref.EventType), string(pref.Channel), pref.Enabled); err != nil {
			return err
		}
	}
	return tx.Commit()
}
