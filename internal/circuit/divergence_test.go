package circuit

import "testing"

// GOV-V-01 §1.7 — the divergence trip is a DETERMINISTIC counter+threshold, not
// a decaying trust score: it trips at exactly the threshold count, every run.
func TestRecordDivergence_TripsDeterministicallyAtThreshold(t *testing.T) {
	b := NewBreaker("agent-1", Thresholds{DivergenceThreshold: 3, CooldownSeconds: 60})

	// First two divergences: counter climbs, breaker stays closed.
	if just := b.RecordDivergence(); just {
		t.Fatal("tripped on the 1st divergence, want closed")
	}
	if ok, _ := b.Check(); !ok {
		t.Fatal("breaker open after 1 divergence, want closed")
	}
	if just := b.RecordDivergence(); just {
		t.Fatal("tripped on the 2nd divergence, want closed")
	}

	// Third divergence crosses the threshold → trips exactly once.
	if just := b.RecordDivergence(); !just {
		t.Fatal("did not trip on the 3rd divergence (threshold=3)")
	}
	if b.TrippedBy() != "circuit_breaker_divergence" {
		t.Fatalf("TrippedBy = %q, want circuit_breaker_divergence", b.TrippedBy())
	}
	if ok, msg := b.Check(); ok {
		t.Fatalf("breaker still closed after crossing threshold; msg=%q", msg)
	}

	// A 4th divergence after the trip does not re-fire the "just tripped" signal.
	if just := b.RecordDivergence(); just {
		t.Fatal("re-fired justTripped after already open — should fire once")
	}
}

// Default threshold is 10 when unset (not disabled).
func TestRecordDivergence_DefaultsTo10(t *testing.T) {
	b := NewBreaker("agent-2", Thresholds{CooldownSeconds: 60})
	if b.Config.DivergenceThreshold != 10 {
		t.Fatalf("default DivergenceThreshold = %d, want 10", b.Config.DivergenceThreshold)
	}
	for i := 0; i < 9; i++ {
		if b.RecordDivergence() {
			t.Fatalf("tripped early at divergence %d (threshold 10)", i+1)
		}
	}
	if !b.RecordDivergence() {
		t.Fatal("did not trip on the 10th divergence")
	}
}
