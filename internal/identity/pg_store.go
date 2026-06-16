package identity

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"

	"github.com/onkernel/kernel/internal/database"
)

type PgAgentStore struct {
	db *sql.DB
}

func NewPgAgentStore(db *sql.DB) *PgAgentStore {
	return &PgAgentStore{db: db}
}

func (s *PgAgentStore) Authenticate(apiKey string) (*Agent, error) {
	if apiKey == "" {
		return nil, errors.New("missing API key")
	}

	rows, err := s.db.Query("SELECT id, name, key_hash, policy_json, customer_id, workspace_id, scopes, is_orchestrator, orchestrator_id, flagged, flag_reason, blocked FROM agents")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	parts := strings.Split(apiKey, "_")
	var agentShort string
	if len(parts) >= 5 && parts[0] == "ok" {
		agentShort = parts[3]
	}

	for rows.Next() {
		var id, name, keyHash, customerID string
		var workspaceID, orchestratorID, flagReason sql.NullString
		var isOrchestrator, flagged, blocked bool
		var policyJson []byte
		var scopes pq.StringArray
		if err := rows.Scan(&id, &name, &keyHash, &policyJson, &customerID, &workspaceID, &scopes, &isOrchestrator, &orchestratorID, &flagged, &flagReason, &blocked); err != nil {
			continue
		}

		if agentShort != "" && !strings.Contains(id, agentShort) && !strings.Contains(strings.ReplaceAll(id, "-", ""), agentShort) {
			continue
		}

		if err := bcrypt.CompareHashAndPassword([]byte(keyHash), []byte(apiKey)); err == nil {
			a := &Agent{
				ID:             id,
				CustomerID:     customerID,
				Name:           name,
				KeyHash:        keyHash,
				Scopes:         []string(scopes),
				IsOrchestrator: isOrchestrator,
				Flagged:        flagged,
				Blocked:        blocked,
			}
			if workspaceID.Valid {
				a.WorkspaceID = workspaceID.String
			}
			if orchestratorID.Valid {
				a.OrchestratorID = orchestratorID.String
			}
			if flagReason.Valid {
				a.FlagReason = flagReason.String
			}
			// Defensive: log if the key's env prefix disagrees with the
			// stored workspace kind. We don't refuse the request — the DB is
			// source of truth — but a mismatch usually means a key minted in
			// one workspace got used against another. Visibility matters.
			if kindFromKey := WorkspaceKindFromKey(apiKey); kindFromKey != "" && workspaceID.Valid {
				if !strings.HasSuffix(workspaceID.String, "-"+kindFromKey) {
					slog.Warn("api key env / workspace mismatch", "agent_id", id, "key_env_kind", kindFromKey, "agent_workspace_id", workspaceID.String)
				}
			}
			var p struct {
				Permissions struct {
					AllowedActions []string `json:"allowed_actions"`
					DeniedActions  []string `json:"denied_actions"`
				} `json:"permissions"`
			}
			json.Unmarshal(policyJson, &p)
			a.AllowedActions = p.Permissions.AllowedActions
			a.DeniedActions = p.Permissions.DeniedActions

			return a, nil
		}
	}

	return nil, errors.New("invalid or unauthorised API key")
}

// Register persists an Agent. agent.WorkspaceID is optional today
// (workspace_id is nullable until PR3 NOT NULL flip); empty string is stored
// as SQL NULL via database.NullString. Callers that know the workspace (the
// playground seeder, the per-customer sandbox seeder, the admin agent-create
// endpoint after PR2 step B4 lands) should set agent.WorkspaceID explicitly.
func (s *PgAgentStore) Register(agent Agent, customerID string) error {
	// Scopes nil-coalesce — same shape as the `pq.Array(nil)` lesson on
	// every NOT NULL TEXT[] column. Sprint 03 §6 migration 000038 sets the
	// column DEFAULT to '{full_access}', but a Register call that passes
	// scopes=nil explicitly would otherwise persist SQL NULL on the upsert
	// branch and trip the NOT NULL. Default to full_access so the back-compat
	// promise extends to every Register call site that hasn't been updated
	// to set scopes.
	scopes := agent.Scopes
	if len(scopes) == 0 {
		scopes = []string{ScopeFullAccess}
	}
	_, err := s.db.Exec(
		`INSERT INTO agents (id, name, key_hash, customer_id, workspace_id, scopes, is_orchestrator, orchestrator_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (id) DO UPDATE SET key_hash = EXCLUDED.key_hash, name = EXCLUDED.name, customer_id = EXCLUDED.customer_id, workspace_id = EXCLUDED.workspace_id, scopes = EXCLUDED.scopes, is_orchestrator = EXCLUDED.is_orchestrator, orchestrator_id = EXCLUDED.orchestrator_id`,
		agent.ID, agent.Name, agent.KeyHash, customerID, database.NullString(agent.WorkspaceID), pq.Array(scopes), agent.IsOrchestrator, database.NullString(agent.OrchestratorID),
	)
	return err
}

func (s *PgAgentStore) List() []Agent {
	rows, err := s.db.Query("SELECT id, name, key_hash, policy_json, customer_id, workspace_id, scopes, is_orchestrator, orchestrator_id, flagged, flag_reason, blocked FROM agents")
	if err != nil {
		return []Agent{}
	}
	defer rows.Close()

	var list []Agent
	for rows.Next() {
		var a Agent
		var policyJson []byte
		var workspaceID, orchestratorID, flagReason sql.NullString
		var scopes pq.StringArray
		if err := rows.Scan(&a.ID, &a.Name, &a.KeyHash, &policyJson, &a.CustomerID, &workspaceID, &scopes, &a.IsOrchestrator, &orchestratorID, &a.Flagged, &flagReason, &a.Blocked); err == nil {
			a.Scopes = []string(scopes)
			if workspaceID.Valid {
				a.WorkspaceID = workspaceID.String
			}
			if orchestratorID.Valid {
				a.OrchestratorID = orchestratorID.String
			}
			if flagReason.Valid {
				a.FlagReason = flagReason.String
			}
			var p struct {
				Permissions struct {
					AllowedActions []string `json:"allowed_actions"`
					DeniedActions  []string `json:"denied_actions"`
				} `json:"permissions"`
			}
			json.Unmarshal(policyJson, &p)
			a.AllowedActions = p.Permissions.AllowedActions
			a.DeniedActions = p.Permissions.DeniedActions
			list = append(list, a)
		}
	}
	return list
}

// AgentBelongsTo reports whether agentID exists and is owned by customerID.
// Single EXISTS query; returns false for not-found and wrong-owner alike (and
// on any error — fail closed) so callers can 404 without leaking existence.
func (s *PgAgentStore) AgentBelongsTo(agentID, customerID string) bool {
	if agentID == "" || customerID == "" {
		return false
	}
	var exists bool
	err := s.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM agents WHERE id = $1 AND customer_id = $2)`,
		agentID, customerID,
	).Scan(&exists)
	if err != nil {
		return false
	}
	return exists
}

// SetFlag sets/clears the durable scope-violation annotation on an agent.
func (s *PgAgentStore) SetFlag(agentID, reason string, flagged bool) error {
	_, err := s.db.Exec(
		`UPDATE agents SET flagged = $2, flag_reason = $3 WHERE id = $1`,
		agentID, flagged, database.NullString(reason),
	)
	return err
}

// SetBlocked sets/clears the proxy-gate authorization block on an agent.
func (s *PgAgentStore) SetBlocked(agentID string, blocked bool) error {
	_, err := s.db.Exec(`UPDATE agents SET blocked = $2 WHERE id = $1`, agentID, blocked)
	return err
}

func (s *PgAgentStore) ListByCustomer(customerID string) []Agent {
	rows, err := s.db.Query("SELECT id, name, key_hash, policy_json, customer_id, workspace_id, scopes, is_orchestrator, orchestrator_id, flagged, flag_reason, blocked FROM agents WHERE customer_id = $1", customerID)
	if err != nil {
		return []Agent{}
	}
	defer rows.Close()

	var list []Agent
	for rows.Next() {
		var a Agent
		var policyJson []byte
		var workspaceID, orchestratorID, flagReason sql.NullString
		var scopes pq.StringArray
		if err := rows.Scan(&a.ID, &a.Name, &a.KeyHash, &policyJson, &a.CustomerID, &workspaceID, &scopes, &a.IsOrchestrator, &orchestratorID, &a.Flagged, &flagReason, &a.Blocked); err == nil {
			a.Scopes = []string(scopes)
			if workspaceID.Valid {
				a.WorkspaceID = workspaceID.String
			}
			if orchestratorID.Valid {
				a.OrchestratorID = orchestratorID.String
			}
			if flagReason.Valid {
				a.FlagReason = flagReason.String
			}
			var p struct {
				Permissions struct {
					AllowedActions []string `json:"allowed_actions"`
					DeniedActions  []string `json:"denied_actions"`
				} `json:"permissions"`
			}
			json.Unmarshal(policyJson, &p)
			a.AllowedActions = p.Permissions.AllowedActions
			a.DeniedActions = p.Permissions.DeniedActions
			list = append(list, a)
		}
	}
	return list
}
