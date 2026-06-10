package approval

import (
	"sync"
	"time"

	"github.com/onkernel/kernel/internal/token"
	"github.com/google/uuid"
)

type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusDenied   Status = "denied"
	StatusExpired  Status = "expired"
)

type Request struct {
	ID         string      `json:"id"`
	ChainID    string      `json:"chain_id"`
	CustomerID string      `json:"customer_id"`
	// WorkspaceID is the sandbox|prod workspace the approval belongs to,
	// inherited from its agent. Lets /api/approvals honor X-Workspace-Kind
	// (Feature 10). Resolved at read time (COALESCE of the stored column and
	// the agent's workspace) so it's correct even for rows written before the
	// column is populated. Empty on the in-memory store.
	WorkspaceID string      `json:"workspace_id,omitempty"`
	AgentID    string      `json:"agent_id"`
	Action     string      `json:"action"`
	Scope      token.Scope `json:"scope"`
	Status     Status      `json:"status"`
	CreatedAt  time.Time   `json:"created_at"`
	ExpiresAt  time.Time   `json:"expires_at"`
	TokenID    string      `json:"token_id,omitempty"` // ID of the token issued after approval
	// RegulatoryAnchor (W1.11 + W1.9-F.anchors) — captured from the originating
	// policy's RegulatoryRefs at CreatePending time. The finalize-time audit
	// row (manual via dashboard OR Slack callback) re-emits these so the
	// approval event carries the same regulatory mapping as the upstream
	// escalation. Pinned at escalation time so a later policy edit doesn't
	// mutate already-pending approvals' audit trail.
	RegulatoryAnchor []string `json:"regulatory_anchor,omitempty"`
}

type ApprovalStore interface {
	// CreatePending records a new pending approval. regulatoryAnchor is the
	// originating policy's RegulatoryRefs — pass nil if the caller doesn't
	// have policy context (manual approvals via legacy paths).
	CreatePending(customerID, agentID, action string, scope token.Scope, ttl time.Duration, chainID string, regulatoryAnchor []string) *Request
	Get(id string) (*Request, bool)
	Finalise(id string, approved bool, tokenID string) (*Request, bool)
	// ListPending returns all pending approvals for the customer (workspace-blind).
	// Use ListPendingByWorkspace for workspace-scoped counts.
	ListPending(customerID string) []*Request
	// ListPendingByWorkspace returns pending approvals filtered by workspace.
	// Pass workspaceID="" for the workspace-blind behaviour of ListPending.
	// The effective workspace per row is COALESCE(pa.workspace_id, agent's
	// workspace_id, '') so rows whose stored column is NULL still filter
	// correctly via the agent join.
	ListPendingByWorkspace(customerID, workspaceID string) []*Request
}

type InMemoryStore struct {
	mu       sync.RWMutex
	requests map[string]*Request
}

func NewInMemoryStore() *InMemoryStore {
	return &InMemoryStore{
		requests: make(map[string]*Request),
	}
}

func (s *InMemoryStore) CreatePending(customerID, agentID, action string, scope token.Scope, ttl time.Duration, chainID string, regulatoryAnchor []string) *Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	id := uuid.New().String()
	req := &Request{
		ID:               id,
		ChainID:          chainID,
		CustomerID:       customerID,
		AgentID:          agentID,
		Action:           action,
		Scope:            scope,
		Status:           StatusPending,
		CreatedAt:        time.Now(),
		ExpiresAt:        time.Now().Add(ttl),
		RegulatoryAnchor: regulatoryAnchor,
	}
	s.requests[id] = req
	return req
}

func (s *InMemoryStore) Get(id string) (*Request, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	req, ok := s.requests[id]
	if ok && req.Status == StatusPending && time.Now().After(req.ExpiresAt) {
		req.Status = StatusExpired
		return req, true
	}
	return req, ok
}

func (s *InMemoryStore) Finalise(id string, approved bool, tokenID string) (*Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.requests[id]
	if !ok || req.Status != StatusPending || time.Now().After(req.ExpiresAt) {
		return nil, false
	}

	if approved {
		req.Status = StatusApproved
		req.TokenID = tokenID
	} else {
		req.Status = StatusDenied
	}
	return req, true
}

func (s *InMemoryStore) ListPending(customerID string) []*Request {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var pending []*Request
	for _, req := range s.requests {
		if req.Status == StatusPending && time.Now().Before(req.ExpiresAt) {
			if customerID == "" || req.CustomerID == customerID {
				pending = append(pending, req)
			}
		}
	}
	return pending
}

// ListPendingByWorkspace filters by workspace. The InMemoryStore doesn't
// resolve agent workspaces (no join), so it filters only on the stored
// WorkspaceID field — adequate for unit tests that exercise approval logic
// without a backing agents table.
func (s *InMemoryStore) ListPendingByWorkspace(customerID, workspaceID string) []*Request {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var pending []*Request
	for _, req := range s.requests {
		if req.Status != StatusPending || !time.Now().Before(req.ExpiresAt) {
			continue
		}
		if customerID != "" && req.CustomerID != customerID {
			continue
		}
		if workspaceID != "" && req.WorkspaceID != workspaceID {
			continue
		}
		pending = append(pending, req)
	}
	return pending
}
