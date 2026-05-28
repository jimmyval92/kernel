package slack

import (
	"errors"
	"testing"
	"time"
)

func TestStateStore_IssueVerifyRoundTrip(t *testing.T) {
	s := NewStateStore()
	st, err := s.Issue("cus_a", "cus_a-prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 64 { // 32 bytes hex
		t.Fatalf("state length: want 64, got %d", len(st))
	}
	cid, wid, err := s.Verify(st)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if cid != "cus_a" || wid != "cus_a-prod" {
		t.Fatalf("binding mismatch: cid=%s wid=%s", cid, wid)
	}
}

// OAuth-2 in QA's test plan: callback with attacker_value for state must
// reject. Verify of an unknown state returns ErrStateUnknown so the handler
// can map to HTTP 400.
func TestStateStore_UnknownStateRejected(t *testing.T) {
	s := NewStateStore()
	_, _, err := s.Verify("attacker_value_not_issued")
	if !errors.Is(err, ErrStateUnknown) {
		t.Fatalf("expected ErrStateUnknown, got %v", err)
	}
}

// Verify is single-use: even within the TTL window, the same state can't be
// consumed twice. Defends against replay if a state token leaks.
func TestStateStore_SingleUse(t *testing.T) {
	s := NewStateStore()
	st, _ := s.Issue("cus_a", "")
	if _, _, err := s.Verify(st); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	_, _, err := s.Verify(st)
	if !errors.Is(err, ErrStateUnknown) {
		t.Fatalf("expected ErrStateUnknown on replay, got %v", err)
	}
}

// OAuth-3 in QA's plan: state older than the 10-minute TTL must reject.
// We pin `now` so the test doesn't actually wait 10 minutes.
func TestStateStore_ExpiryRejected(t *testing.T) {
	s := NewStateStore()
	start := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return start }
	st, _ := s.Issue("cus_a", "")

	// Jump now past the TTL.
	s.now = func() time.Time { return start.Add(StateTTL + 1*time.Second) }
	_, _, err := s.Verify(st)
	if !errors.Is(err, ErrStateExpired) {
		t.Fatalf("expected ErrStateExpired, got %v", err)
	}
}

func TestStateStore_IssueRejectsEmptyCustomer(t *testing.T) {
	s := NewStateStore()
	if _, err := s.Issue("", ""); err == nil {
		t.Fatal("expected error issuing state without customer ID")
	}
}

// gc runs lazily on every Issue. Stale entries shouldn't accumulate.
func TestStateStore_LazyGC(t *testing.T) {
	s := NewStateStore()
	start := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return start }
	for i := 0; i < 5; i++ {
		if _, err := s.Issue("cus_a", ""); err != nil {
			t.Fatal(err)
		}
	}
	if s.Size() != 5 {
		t.Fatalf("pre-gc size: want 5, got %d", s.Size())
	}
	// Advance past TTL, issue one more — gc should drop the 5 stale ones,
	// leaving only the new entry.
	s.now = func() time.Time { return start.Add(StateTTL + 1*time.Second) }
	if _, err := s.Issue("cus_b", ""); err != nil {
		t.Fatal(err)
	}
	if s.Size() != 1 {
		t.Fatalf("post-gc size: want 1, got %d", s.Size())
	}
}
