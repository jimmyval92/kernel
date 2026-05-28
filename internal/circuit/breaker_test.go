package circuit

import (
	"testing"
	"time"
)

func TestNewBreaker_StartsClosed(t *testing.T) {
	b := NewBreaker("agent-1", Thresholds{ErrorThreshold: 3, WindowSeconds: 60, CooldownSeconds: 10})
	if b.State != StateClosed {
		t.Errorf("new breaker state = %s, want closed", b.State)
	}
}

func TestBreaker_CheckPasses_WhenClosed(t *testing.T) {
	b := NewBreaker("agent-1", Thresholds{ErrorThreshold: 5, WindowSeconds: 60, CooldownSeconds: 10})
	ok, msg := b.Check()
	if !ok {
		t.Errorf("Check() = false, %q; want true", msg)
	}
}

func TestBreaker_TripsOnErrorThreshold(t *testing.T) {
	b := NewBreaker("agent-1", Thresholds{ErrorThreshold: 3, WindowSeconds: 60, CooldownSeconds: 10})

	for i := 0; i < 3; i++ {
		b.RecordError()
	}

	ok, _ := b.Check()
	if ok {
		t.Error("Check() = true after hitting error threshold; want false")
	}
	if b.State != StateOpen {
		t.Errorf("state = %s, want open", b.State)
	}
}

func TestBreaker_TripsOnSpendThreshold(t *testing.T) {
	b := NewBreaker("agent-1", Thresholds{
		ErrorThreshold:  10,
		WindowSeconds:   60,
		CooldownSeconds: 10,
		SpendHourly:     100.0,
	})

	b.RecordSpend(50.0)
	b.RecordSpend(60.0) // total = 110, over 100

	ok, _ := b.Check()
	if ok {
		t.Error("Check() = true after exceeding spend threshold; want false")
	}
}

func TestBreaker_RecoverAfterCooldown(t *testing.T) {
	b := NewBreaker("agent-1", Thresholds{ErrorThreshold: 1, WindowSeconds: 60, CooldownSeconds: 1})

	b.RecordError()
	ok, _ := b.Check()
	if ok {
		t.Fatal("expected circuit to trip")
	}

	// Wait for cooldown to expire
	time.Sleep(1100 * time.Millisecond)

	ok, _ = b.Check()
	if !ok {
		t.Error("Check() = false after cooldown expired; want true")
	}
	if b.State != StateClosed {
		t.Errorf("state = %s after cooldown, want closed", b.State)
	}
}

func TestBreaker_RateLimit(t *testing.T) {
	b := NewBreaker("agent-1", Thresholds{
		ErrorThreshold:  10,
		WindowSeconds:   60,
		CooldownSeconds: 10,
		RateLimitHourly: 5,
	})

	for i := 0; i < 5; i++ {
		b.RecordRequest()
	}

	ok, _ := b.CheckRate()
	if ok {
		t.Error("CheckRate() = true after hitting rate limit; want false")
	}
}

func TestManager_GetBreaker_CreatesIfMissing(t *testing.T) {
	m := NewManager(Thresholds{ErrorThreshold: 5, WindowSeconds: 60, CooldownSeconds: 300})
	b := m.GetBreaker("new-agent")
	if b == nil {
		t.Fatal("GetBreaker returned nil for new agent")
	}
	if b.AgentID != "new-agent" {
		t.Errorf("AgentID = %q, want %q", b.AgentID, "new-agent")
	}
}

func TestManager_GetBreaker_ReturnsSame(t *testing.T) {
	m := NewManager(Thresholds{ErrorThreshold: 5, WindowSeconds: 60, CooldownSeconds: 300})
	b1 := m.GetBreaker("agent-x")
	b2 := m.GetBreaker("agent-x")
	if b1 != b2 {
		t.Error("GetBreaker returned different instances for same agent")
	}
}

func TestManager_Reset(t *testing.T) {
	m := NewManager(Thresholds{ErrorThreshold: 1, WindowSeconds: 60, CooldownSeconds: 300})
	b := m.GetBreaker("agent-1")
	b.RecordError()
	b.Check() // trips

	m.Reset("agent-1")
	if b.State != StateClosed {
		t.Errorf("state after reset = %s, want closed", b.State)
	}
}

func TestManager_GetStatus(t *testing.T) {
	m := NewManager(Thresholds{ErrorThreshold: 1, WindowSeconds: 60, CooldownSeconds: 300})
	b := m.GetBreaker("agent-1")
	m.GetBreaker("agent-2") // closed

	b.RecordError()
	b.Check() // trips agent-1

	status := m.GetStatus()
	if !status["agent-1"] {
		t.Error("agent-1 should be open")
	}
	if status["agent-2"] {
		t.Error("agent-2 should be closed")
	}
}
