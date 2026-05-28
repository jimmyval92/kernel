package slack

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// StateTTL bounds how long an OAuth state token stays valid between the
// /oauth/start redirect and the callback. Captured here so OAuth-3 in the
// W1.9 test plan (stale state rejection) has a single knob.
const StateTTL = 10 * time.Minute

// Errors returned by Verify. Distinct so the handler can map to the right
// HTTP status: ErrStateUnknown / ErrStateExpired → 400, ErrStateMismatch
// only happens if the caller mishandles the round-trip.
var (
	ErrStateUnknown = errors.New("oauth state unknown (CSRF guard)")
	ErrStateExpired = errors.New("oauth state expired")
)

// StateEntry binds an in-flight OAuth flow to the originating Kernel
// customer + workspace so the callback can persist the integration row
// against the correct tenant. nonceClock is captured so tests can pin time.
type stateEntry struct {
	customerID  string
	workspaceID string
	issuedAt    time.Time
}

// StateStore is a tiny in-memory CSRF-state store with TTL eviction. Per
// W1.9 scale assumptions, OAuth installs happen O(1) per customer per
// lifetime; a single proxy instance handles them all comfortably. If we
// ever need to scale OAuth across multiple instances, swap to Postgres or
// Redis backed — the interface stays the same.
type StateStore struct {
	mu      sync.Mutex
	entries map[string]stateEntry
	now     func() time.Time // injectable for tests
}

func NewStateStore() *StateStore {
	return &StateStore{
		entries: make(map[string]stateEntry),
		now:     time.Now,
	}
}

// Issue mints a fresh random state token bound to (customerID, workspaceID).
// 32-byte random → 64-char hex string. workspaceID may be empty (customer-
// wide install).
func (s *StateStore) Issue(customerID, workspaceID string) (string, error) {
	if customerID == "" {
		return "", fmt.Errorf("customerID required to issue state")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate state: %w", err)
	}
	state := hex.EncodeToString(buf)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[state] = stateEntry{
		customerID:  customerID,
		workspaceID: workspaceID,
		issuedAt:    s.now(),
	}
	// Lazy GC: walk a few candidates and drop expired ones. Keeps memory
	// bounded without a background goroutine.
	s.gcLocked()
	return state, nil
}

// Verify consumes a state token. Returns the bound (customerID, workspaceID)
// on success and removes the entry to prevent replay. Distinct errors for
// unknown vs expired so the handler returns a precise message.
func (s *StateStore) Verify(state string) (customerID, workspaceID string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[state]
	if !ok {
		return "", "", ErrStateUnknown
	}
	// Single-use: delete unconditionally so a captured state can't be
	// replayed even within the TTL window.
	delete(s.entries, state)
	if s.now().Sub(e.issuedAt) > StateTTL {
		return "", "", ErrStateExpired
	}
	return e.customerID, e.workspaceID, nil
}

// gcLocked drops expired entries. Cheap because the map should never grow
// past a handful of in-flight installs in practice. Caller holds s.mu.
func (s *StateStore) gcLocked() {
	cutoff := s.now().Add(-StateTTL)
	for k, e := range s.entries {
		if e.issuedAt.Before(cutoff) {
			delete(s.entries, k)
		}
	}
}

// Size reports the current entry count (post-GC). Used by tests; not part
// of the production API surface.
func (s *StateStore) Size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
