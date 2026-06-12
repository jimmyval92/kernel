package circuit

import (
	"fmt"
	"sync"
	"time"
)

type State string

const (
	StateClosed State = "closed"
	StateOpen   State = "open"
)

// Thresholds defines the limits for a specific agent breaker
type Thresholds struct {
	ErrorThreshold  int
	WindowSeconds   int
	CooldownSeconds int
	SpendHourly     float64
	RateLimitHourly int
	// DivergenceThreshold (GOV-V-01 §1.7) — execution-verification divergences
	// per hour before the breaker trips. 0 → default 10. Deterministic
	// counter+threshold loop-closure, NOT an adaptive trust score.
	DivergenceThreshold int
}

type Breaker struct {
	mu                sync.RWMutex
	AgentID           string
	Config            Thresholds
	ErrorCounter      *WindowCounter
	SpendCounter      *SpendCounter
	RateCounter       *WindowCounter
	DivergenceCounter *WindowCounter
	State             State
	OpenUntil         time.Time
	// trippedBy records what tripped the breaker so the denial can be attributed
	// (e.g. decision_source=circuit_breaker_divergence). Cleared on close.
	trippedBy string
}

func NewBreaker(agentID string, cfg Thresholds) *Breaker {
	window := time.Duration(cfg.WindowSeconds) * time.Second
	if cfg.DivergenceThreshold == 0 {
		cfg.DivergenceThreshold = 10 // GOV-V-01 default divergence_rate_threshold_per_hour
	}
	return &Breaker{
		AgentID:           agentID,
		Config:            cfg,
		ErrorCounter:      NewWindowCounter(window),
		SpendCounter:      NewSpendCounter(window),
		RateCounter:       NewWindowCounter(time.Hour), // 1 hour window for rate limiting
		DivergenceCounter: NewWindowCounter(time.Hour), // GOV-V-01 divergence rate window
		State:             StateClosed,
	}
}

func (b *Breaker) Check() (bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.State == StateOpen {
		if time.Now().After(b.OpenUntil) {
			b.State = StateClosed
			b.trippedBy = ""
			return true, ""
		}
		remaining := time.Until(b.OpenUntil).Seconds()
		return false, fmt.Sprintf("Circuit is OPEN for agent %s. Cooldown remaining: %.0fs", b.AgentID, remaining)
	}

	if b.Config.ErrorThreshold > 0 && b.ErrorCounter.Count() >= b.Config.ErrorThreshold {
		b.trip("error_threshold_exceeded")
		return false, "Circuit TRIP: Too many errors in sliding window."
	}

	// GOV-V-01 §1.7 — deterministic loop closure: persistent execution
	// divergence trips the breaker. Counter+threshold, not a trust score.
	if b.Config.DivergenceThreshold > 0 && b.DivergenceCounter.Count() >= b.Config.DivergenceThreshold {
		b.trip("circuit_breaker_divergence")
		return false, "Circuit TRIP: execution divergence rate threshold exceeded."
	}

	if b.Config.SpendHourly > 0 && b.SpendCounter.Total() >= b.Config.SpendHourly {
		b.trip("spend_threshold_exceeded")
		return false, "Circuit TRIP: Hourly spend threshold exceeded."
	}

	return true, ""
}

func (b *Breaker) CheckRate() (bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Floor: 10/hour min as per requirements. But handled in Config parsing.
	if b.Config.RateLimitHourly > 0 && b.RateCounter.Count() >= b.Config.RateLimitHourly {
		return false, fmt.Sprintf("Rate limit exceeded: %d requests per hour allowed.", b.Config.RateLimitHourly)
	}
	return true, ""
}

func (b *Breaker) RecordRequest() {
	// Increment rate counter
	b.RateCounter.Increment()
}

func (b *Breaker) RecordError() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ErrorCounter.Increment()
}

func (b *Breaker) RecordSpend(amount float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.SpendCounter.Add(amount)
}

// RecordDivergence increments the per-agent execution-divergence counter (call
// it on every non-match reconciliation). Returns true if THIS call crossed the
// threshold and tripped the breaker — the caller emits
// circuit_breaker_tripped_by_divergence exactly once on that transition.
// Deterministic: the trip happens at the same count every run.
func (b *Breaker) RecordDivergence() (justTripped bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.DivergenceCounter.Increment()
	if b.State == StateClosed && b.Config.DivergenceThreshold > 0 && b.DivergenceCounter.Count() >= b.Config.DivergenceThreshold {
		b.trip("circuit_breaker_divergence")
		return true
	}
	return false
}

// TrippedBy returns the reason the breaker last tripped (e.g.
// "circuit_breaker_divergence"), for attributing the denial's decision_source.
func (b *Breaker) TrippedBy() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.trippedBy
}

func (b *Breaker) trip(reason string) {
	b.State = StateOpen
	b.OpenUntil = time.Now().Add(time.Duration(b.Config.CooldownSeconds) * time.Second)
	b.trippedBy = reason
}

type Manager struct {
	mu       sync.RWMutex
	breakers map[string]*Breaker
	defaults Thresholds
}

func NewManager(defaults Thresholds) *Manager {
	return &Manager{
		breakers: make(map[string]*Breaker),
		defaults: defaults,
	}
}

func (m *Manager) GetBreaker(agentID string) *Breaker {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, ok := m.breakers[agentID]; ok {
		return b
	}
	b := NewBreaker(agentID, m.defaults)
	m.breakers[agentID] = b
	return b
}

func (m *Manager) GetStatus() map[string]bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	status := make(map[string]bool)
	for id, b := range m.breakers {
		b.mu.RLock()
		status[id] = (b.State == StateOpen)
		b.mu.RUnlock()
	}
	return status
}

func (m *Manager) Reset(agentID string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if b, ok := m.breakers[agentID]; ok {
		b.mu.Lock()
		b.State = StateClosed
		b.mu.Unlock()
	}
}
