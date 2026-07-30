package approval

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/onkernel/kernel/internal/token"
)

type PgApprovalStore struct {
	db *sql.DB
}

func NewPgApprovalStore(db *sql.DB) *PgApprovalStore {
	return &PgApprovalStore{db: db}
}

func (s *PgApprovalStore) CreatePending(customerID, agentID, action string, scope token.Scope, ttl time.Duration, chainID string, regulatoryAnchor []string) *Request {
	req := &Request{
		ID:               uuid.New().String(),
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

	scopeJson, _ := json.Marshal(scope)

	// W1.9-F.anchors — regulatory_anchor is TEXT[] NOT NULL DEFAULT '{}'.
	// `pq.Array(nil)` produces SQL NULL, which violates NOT NULL. Coalesce
	// a nil slice to an empty []string so the SQL value is `{}` instead.
	// (Subtle but caught by the playground integration test on first run.)
	anchors := regulatoryAnchor
	if anchors == nil {
		anchors = []string{}
	}
	_, err := s.db.Exec(`
		INSERT INTO pending_approvals (id, chain_id, customer_id, agent_id, action, scope, status, created_at, expires_at, regulatory_anchor)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, req.ID, req.ChainID, req.CustomerID, req.AgentID, req.Action, scopeJson, string(req.Status), req.CreatedAt, req.ExpiresAt, pq.Array(anchors))

	if err != nil {
		return nil
	}
	return req
}

func (s *PgApprovalStore) Get(id string) (*Request, bool) {
	var req Request
	var chainID, tokenID sql.NullString
	var scopeJson []byte
	var status string
	var regAnchor pq.StringArray

	err := s.db.QueryRow(`
		SELECT id, chain_id, customer_id, agent_id, action, scope, status, token_id, created_at, expires_at, regulatory_anchor
		FROM pending_approvals WHERE id = $1
	`, id).Scan(&req.ID, &chainID, &req.CustomerID, &req.AgentID, &req.Action, &scopeJson, &status, &tokenID, &req.CreatedAt, &req.ExpiresAt, &regAnchor)

	if err != nil {
		return nil, false
	}

	if len(scopeJson) > 0 {
		json.Unmarshal(scopeJson, &req.Scope)
	}
	req.Status = Status(status)
	req.RegulatoryAnchor = []string(regAnchor)
	if chainID.Valid {
		req.ChainID = chainID.String
	}
	if tokenID.Valid {
		req.TokenID = tokenID.String
	}

	// Expiration disabled per CPO requirement
	/*
		if req.Status == StatusPending && time.Now().After(req.ExpiresAt) {
			req.Status = StatusExpired
			s.db.Exec("UPDATE pending_approvals SET status = $1 WHERE id = $2", string(StatusExpired), id)
		}
	*/

	return &req, true
}

func (s *PgApprovalStore) Finalise(id string, approved bool, tokenID string) (*Request, bool) {
	req, ok := s.Get(id)
	if !ok || req.Status != StatusPending {
		return nil, false
	}

	var newStatus Status
	if approved {
		newStatus = StatusApproved
		req.TokenID = tokenID
	} else {
		newStatus = StatusDenied
	}
	req.Status = newStatus

	_, err := s.db.Exec("UPDATE pending_approvals SET status = $1, token_id = $2 WHERE id = $3",
		string(newStatus), tokenID, id)

	if err != nil {
		return nil, false
	}

	return req, true
}

func (s *PgApprovalStore) ListPending(customerID string) []*Request {
	return s.listPendingFiltered(customerID, "")
}

// ListPendingByWorkspace filters via the effective workspace per row
// (COALESCE(pa.workspace_id, a.workspace_id, ”)) so existing rows whose
// stored column is NULL still filter correctly through the agent join. Pass
// workspaceID="" to disable the workspace filter (equivalent to ListPending).
func (s *PgApprovalStore) ListPendingByWorkspace(customerID, workspaceID string) []*Request {
	return s.listPendingFiltered(customerID, workspaceID)
}

func (s *PgApprovalStore) listPendingFiltered(customerID, workspaceID string) []*Request {
	// workspace_id is resolved via COALESCE(stored column, agent's workspace)
	// so the value is correct whether or not the column has been populated on
	// the row yet (Feature 10). LEFT JOIN so a row whose agent was deleted
	// still lists (with whatever the stored column holds, or '').
	//
	// Workspace filter pushes COALESCE into the WHERE so rows whose stored
	// pa.workspace_id is NULL still filter correctly via the agent's workspace.
	// $4 = '' disables the filter; non-empty enforces exact match on effective
	// workspace.
	rows, err := s.db.Query(`
		SELECT pa.id, pa.chain_id, pa.customer_id, pa.agent_id, pa.action, pa.scope, pa.status,
		       pa.created_at, pa.expires_at, pa.regulatory_anchor,
		       COALESCE(pa.workspace_id, a.workspace_id, '') AS workspace_id
		FROM pending_approvals pa
		LEFT JOIN agents a ON a.id = pa.agent_id
		WHERE pa.status = $1
		  AND pa.expires_at > $2
		  AND ($3 = '' OR pa.customer_id = $3)
		  AND ($4 = '' OR COALESCE(pa.workspace_id, a.workspace_id, '') = $4)
		ORDER BY pa.created_at DESC
	`, string(StatusPending), time.Now(), customerID, workspaceID)

	if err != nil {
		return nil
	}
	defer rows.Close()

	var pending []*Request
	for rows.Next() {
		var req Request
		var chainID sql.NullString
		var scopeJson []byte
		var status string
		var regAnchor pq.StringArray
		var workspaceID string

		err := rows.Scan(&req.ID, &chainID, &req.CustomerID, &req.AgentID, &req.Action, &scopeJson, &status, &req.CreatedAt, &req.ExpiresAt, &regAnchor, &workspaceID)
		if err == nil {
			if len(scopeJson) > 0 {
				json.Unmarshal(scopeJson, &req.Scope)
			}
			req.Status = Status(status)
			req.RegulatoryAnchor = []string(regAnchor)
			req.WorkspaceID = workspaceID
			if chainID.Valid {
				req.ChainID = chainID.String
			}
			pending = append(pending, &req)
		}
	}
	return pending
}

// StartTimeoutWorker runs continuously to proactively expire and escalate old requests
func (s *PgApprovalStore) StartTimeoutWorker() {
	ticker := time.NewTicker(1 * time.Minute)
	go func() {
		for range ticker.C {
			/*
				// Expiration worker disabled per CPO requirement
				_, err := s.db.Exec(`
					UPDATE pending_approvals
					SET status = $1
					WHERE status = $2 AND expires_at < $3
				`, string(StatusExpired), string(StatusPending), time.Now())
				if err != nil {
					continue
				}
			*/
		}
	}()
}
