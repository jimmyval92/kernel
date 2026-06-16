package identity

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type Agent struct {
	ID         string `json:"id"`
	CustomerID string `json:"customer_id,omitempty"`
	// WorkspaceID is the sandbox-or-prod workspace this agent belongs to.
	// Nullable in the DB (workspace_id is nullable on agents until PR3 NOT
	// NULL flip). API-key namespacing (PR2 step B4) routes the agent to the
	// workspace whose kind matches the key prefix (ok_sand_ vs ok_live_).
	WorkspaceID    string   `json:"workspace_id,omitempty"`
	Name           string   `json:"name"`
	AllowedActions []string `json:"allowed_actions"`
	DeniedActions  []string `json:"denied_actions"`
	KeyHash        string   `json:"-"` // Never expose key hash
	// Scopes restricts what the bearer of this API key may do. Sprint 03 §6
	// migration 000038 added the column with DEFAULT '{full_access}' — every
	// pre-existing key + every new key whose creation request omits scopes
	// grandfathers into full_access (no behaviour change vs pre-§6).
	Scopes []string `json:"scopes,omitempty"`
	// A2A static topology (migration 000042). IsOrchestrator marks an agent that
	// delegates to others; OrchestratorID is the orchestrator a child acts under.
	// Standalone agents leave both empty/false. This is the DECLARED hierarchy
	// (drives the registry topology view + scope checks) — distinct from the
	// runtime per-decision delegation evidence on audit_events.
	IsOrchestrator bool   `json:"is_orchestrator,omitempty"`
	OrchestratorID string `json:"orchestrator_id,omitempty"`
	// A2A agent lifecycle (migration 000043). Flagged is a durable annotation —
	// set automatically when an orchestrator pushes a delegated child past its
	// own policy (a2a_scope_violation); it does NOT stop the agent. Blocked is
	// authorization revocation: a blocked agent is denied at the proxy gate (it
	// can keep running externally but can't get a decision through Kernel).
	Flagged    bool   `json:"flagged,omitempty"`
	FlagReason string `json:"flag_reason,omitempty"`
	Blocked    bool   `json:"blocked,omitempty"`
}

// Scope vocabulary. Centralised so handlers + migrations + docs stay in sync.
const (
	ScopeFullAccess = "full_access"
	ScopeAuditRead  = "audit:read"
)

// HasScope reports whether the bearer's scopes include `want` OR the umbrella
// `full_access` scope. Always returns false for a nil/empty Scopes slice —
// defense in depth against a write path that somehow lands a key with no
// scopes (the NOT NULL DEFAULT in migration 000038 should make this unreachable).
func (a *Agent) HasScope(want string) bool {
	if a == nil || len(a.Scopes) == 0 {
		return false
	}
	for _, s := range a.Scopes {
		if s == want || s == ScopeFullAccess {
			return true
		}
	}
	return false
}

func (a *Agent) ValidateKey(key string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(a.KeyHash), []byte(key))
	return err == nil
}

// AgentStore interface allows both memory and database implementations
type AgentStore interface {
	Authenticate(apiKey string) (*Agent, error)
	Register(agent Agent, customerID string) error
	List() []Agent
	ListByCustomer(customerID string) []Agent
	// AgentBelongsTo reports whether agentID exists AND is owned by customerID.
	// Returns false for BOTH "not found" and "owned by another customer" so
	// callers can return 404 without leaking the agent's existence across
	// tenants. Used by tenant-isolation checks on agent-scoped endpoints.
	AgentBelongsTo(agentID, customerID string) bool
	// SetFlag sets/clears the durable scope-violation annotation (A2A).
	SetFlag(agentID, reason string, flagged bool) error
	// SetBlocked sets/clears the proxy-gate authorization block (A2A).
	SetBlocked(agentID string, blocked bool) error
}

type InMemoryAgentStore struct {
	agents map[string]*Agent
}

func NewInMemoryAgentStore(agents []Agent) *InMemoryAgentStore {
	store := &InMemoryAgentStore{agents: make(map[string]*Agent)}
	for _, a := range agents {
		store.agents[a.ID] = &Agent{
			ID:             a.ID,
			Name:           a.Name,
			KeyHash:        a.KeyHash,
			AllowedActions: a.AllowedActions,
			DeniedActions:  a.DeniedActions,
		}
	}
	return store
}

func (s *InMemoryAgentStore) Authenticate(apiKey string) (*Agent, error) {
	if apiKey == "" {
		return nil, errors.New("missing API key")
	}

	parts := strings.Split(apiKey, "_")
	var agentShort string
	if len(parts) >= 5 && parts[0] == "ok" {
		agentShort = parts[3]
	}

	for _, agent := range s.agents {
		if agentShort != "" && !strings.Contains(agent.ID, agentShort) && !strings.Contains(strings.ReplaceAll(agent.ID, "-", ""), agentShort) {
			// Skip bcrypt for obvious mismatches (performance optimization)
			continue
		}
		if agent.ValidateKey(apiKey) {
			return agent, nil
		}
	}

	return nil, errors.New("invalid or unauthorised API key")
}

// Canonical API-key env prefixes. Per pricing spec / Phase 4 workspace
// separation: customer-facing keys carry the prefix of the workspace they
// were minted under so the customer can tell at a glance whether a key is
// going to hit sandbox or prod. The DB is still the source of truth for
// routing (agent.workspace_id) — the prefix is informational + lets us add a
// defensive mismatch warning later.
const (
	KeyEnvSandbox    = "sand"
	KeyEnvProduction = "live"
	KeyEnvPlayground = "play"
	KeyEnvAdmin      = "admin"
)

// KeyEnvForWorkspaceKind maps a workspace.kind ("sandbox" / "prod") to the
// matching API-key env prefix. Unknown kinds default to KeyEnvProduction —
// fail closed on the production side rather than minting a sandbox key.
func KeyEnvForWorkspaceKind(kind string) string {
	switch kind {
	case "sandbox":
		return KeyEnvSandbox
	case "prod":
		return KeyEnvProduction
	default:
		return KeyEnvProduction
	}
}

// WorkspaceKindFromKey extracts the workspace kind ("sandbox" / "prod") from
// an API key's env segment. Returns "" for keys whose env doesn't map to a
// workspace kind (e.g. playground, admin) or for malformed keys.
//
// Defensive use: if this returns "sandbox" but agent.WorkspaceID belongs to a
// prod workspace, the caller can log a mismatch warning. The DB stays the
// source of truth — never refuse a request based on prefix alone.
func WorkspaceKindFromKey(apiKey string) string {
	parts := strings.Split(apiKey, "_")
	if len(parts) < 5 || parts[0] != "ok" {
		return ""
	}
	switch parts[1] {
	case KeyEnvSandbox:
		return "sandbox"
	case KeyEnvProduction:
		return "prod"
	default:
		return ""
	}
}

// GenerateAPIKey generates a new API key and its bcrypt hash matching the
// Kernel auth spec. `env` is one of KeyEnv* — use KeyEnvForWorkspaceKind when
// minting a key for a workspace-scoped agent.
func GenerateAPIKey(env, tenantID, agentID string) (string, string) {
	tenantShort := tenantID
	if len(tenantID) > 4 {
		tenantShort = tenantID[:4]
	}
	agentShort := agentID
	if len(agentID) > 3 {
		agentShort = agentID[:3]
	}

	b := make([]byte, 10) // 20 hex chars
	rand.Read(b)
	randomPart := hex.EncodeToString(b)

	apiKey := "ok_" + env + "_" + strings.ToLower(tenantShort) + "_" + strings.ToLower(agentShort) + "_" + randomPart
	hash, _ := bcrypt.GenerateFromPassword([]byte(apiKey), bcrypt.DefaultCost)

	return apiKey, string(hash)
}

// Register adds a new Agent to the in-memory store
func (s *InMemoryAgentStore) Register(agent Agent, customerID string) error {
	s.agents[agent.ID] = &agent
	return nil
}

// List returns all registered agents
func (s *InMemoryAgentStore) List() []Agent {
	list := make([]Agent, 0, len(s.agents))
	for _, a := range s.agents {
		list = append(list, *a)
	}
	return list
}

// ListByCustomer returns only agents belonging to the specified customer
func (s *InMemoryAgentStore) ListByCustomer(customerID string) []Agent {
	list := make([]Agent, 0)
	for _, a := range s.agents {
		if a.CustomerID == customerID {
			list = append(list, *a)
		}
	}
	return list
}

func (s *InMemoryAgentStore) SetFlag(agentID, reason string, flagged bool) error {
	if a, ok := s.agents[agentID]; ok {
		a.Flagged = flagged
		a.FlagReason = reason
	}
	return nil
}

func (s *InMemoryAgentStore) SetBlocked(agentID string, blocked bool) error {
	if a, ok := s.agents[agentID]; ok {
		a.Blocked = blocked
	}
	return nil
}

// AgentBelongsTo reports whether agentID is owned by customerID.
func (s *InMemoryAgentStore) AgentBelongsTo(agentID, customerID string) bool {
	if agentID == "" || customerID == "" {
		return false
	}
	a, ok := s.agents[agentID]
	return ok && a.CustomerID == customerID
}
