package token

import (
	"sync"
	"time"

	"github.com/google/uuid"
)

type Scope struct {
	ChainID  string                 `json:"chain_id"`
	Action   string                 `json:"action"`
	Target   string                 `json:"target"`
	Amount   float64                `json:"amount"`
	Currency string                 `json:"currency"`
	Params   map[string]interface{} `json:"params"`

	// Execution verification (Sprint 04, GOV-V-01). Stamped at ALLOW time so
	// /v1/execute can reconcile what actually executed against what was
	// approved without a DB round-trip on the egress hot path.
	//   DecisionID          — audit-event id of the ALLOW (the reconciliation
	//                          row's parent_audit_id).
	//   ApprovedFingerprint — SHA-256 over the approved material params.
	//   FingerprintInputs   — the canonical material JSON the approved
	//                          fingerprint was taken over.
	// Empty on tokens issued before this feature / for non-verified customers.
	DecisionID          string `json:"decision_id,omitempty"`
	ApprovedFingerprint []byte `json:"approved_fingerprint,omitempty"`
	FingerprintInputs   []byte `json:"fingerprint_inputs,omitempty"`
}

type Token struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	Scope     Scope     `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
	Consumed  bool      `json:"consumed"`
}

type TokenStore struct {
	mu     sync.RWMutex
	tokens map[string]*Token
}

func NewTokenStore() *TokenStore {
	return &TokenStore{
		tokens: make(map[string]*Token),
	}
}

func (s *TokenStore) CreateToken(agentID string, scope Scope, ttl time.Duration) *Token {
	s.mu.Lock()
	defer s.mu.Unlock()

	id := uuid.New().String()
	token := &Token{
		ID:        id,
		AgentID:   agentID,
		Scope:     scope,
		ExpiresAt: time.Now().Add(ttl),
		Consumed:  false,
	}
	s.tokens[id] = token
	return token
}

func (s *TokenStore) GetAndConsume(id string) (*Token, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	token, ok := s.tokens[id]
	if !ok || token.Consumed || time.Now().After(token.ExpiresAt) {
		return nil, false
	}
	token.Consumed = true
	// In-memory Phase 1: We could delete it, but marking consumed for now.
	return token, true
}
