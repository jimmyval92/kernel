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
}

type Breaker struct {
	mu           sync.RWMutex
	AgentID      string
	Config       Thresholds
	ErrorCounter *WindowCounter
	SpendCounter *SpendCounter
	RateCounter  *WindowCounter
	State        State
	OpenUntil    time.Time
}

func NewBreaker(agentID string, cfg Thresholds) *Breaker {
	window := time.Duration(cfg.WindowSeconds) * time.Second
	return &Breaker{
		AgentID:      agentID,
		Config:       cfg,
		ErrorCounter: NewWindowCounter(window),
		SpendCounter: NewSpendCounter(window),
		RateCounter:  NewWindowCounter(time.Hour), // 1 hour window for rate limiting
		State:        StateClosed,
	}
}

func (b *Breaker) Check() (bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.State == StateOpen {
		if time.Now().After(b.OpenUntil) {
			b.State = StateClosed
			return true, ""
		}
		remaining := time.Until(b.OpenUntil).Seconds()
		return false, fmt.Sprintf("Circuit is OPEN for agent %s. Cooldown remaining: %.0fs", b.AgentID, remaining)
	}

	if b.Config.ErrorThreshold > 0 && b.ErrorCounter.Count() >= b.Config.ErrorThreshold {
		b.trip("error_threshold_exceeded")
		return false, "Circuit TRIP: Too many errors in sliding window."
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

func (b *Breaker) trip(reason string) {
	b.State = StateOpen
	b.OpenUntil = time.Now().Add(time.Duration(b.Config.CooldownSeconds) * time.Second)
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
