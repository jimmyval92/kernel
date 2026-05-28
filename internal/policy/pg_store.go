package policy

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/lib/pq"

	"github.com/onkernel/kernel/internal/database"
)

type Store interface {
	GetPolicy(id string) (*AgentPolicy, error)
	GetGuardrail(id string) (*GuardrailSet, error)
	GetControlGroup(id string) (*ControlGroup, error)

	SavePolicy(p *AgentPolicy) error
	SaveGuardrail(gr *GuardrailSet) error
	SaveControlGroup(cg *ControlGroup) error

	AttachPolicy(agentID, policyID string) error
	DetachPolicy(agentID, policyID string) error
	ListPoliciesForAgent(agentID string) ([]*AgentPolicy, error)

	ListPoliciesByCustomer(customerID string) ([]*AgentPolicy, error)
	ListGuardrailsByCustomer(customerID string) ([]*GuardrailSet, error)
	ListControlGroupsByCustomer(customerID string) ([]*ControlGroup, error)
}

type PgPolicyStore struct {
	db *sql.DB
}

func NewPgPolicyStore(db *sql.DB) *PgPolicyStore {
	return &PgPolicyStore{db: db}
}

func (s *PgPolicyStore) GetPolicy(id string) (*AgentPolicy, error) {
	var p AgentPolicy
	var rulesJSON []byte
	var guardrailID, controlID, workspaceID sql.NullString
	var regRefs pq.StringArray
	query := "SELECT id, name, customer_id, workspace_id, agent_id, guardrail_id, control_id, rules_json, encryption_enabled, regulatory_refs FROM policies WHERE id = $1"
	err := s.db.QueryRow(query, id).Scan(&p.ID, &p.Name, &p.CustomerID, &workspaceID, &p.AgentID, &guardrailID, &controlID, &rulesJSON, &p.EncryptionEnabled, &regRefs)
	if err != nil {
		return nil, err
	}
	if workspaceID.Valid {
		p.WorkspaceID = workspaceID.String
	}
	p.GuardrailID = guardrailID.String
	p.ControlID = controlID.String
	p.RegulatoryRefs = []string(regRefs)
	err = json.Unmarshal(rulesJSON, &p.Rules)
	return &p, err
}

func (s *PgPolicyStore) GetGuardrail(id string) (*GuardrailSet, error) {
	var gr GuardrailSet
	var settingsJSON []byte
	query := "SELECT id, name, customer_id, settings FROM guardrails WHERE id = $1"
	err := s.db.QueryRow(query, id).Scan(&gr.ID, &gr.Name, &gr.CustomerID, &settingsJSON)
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(settingsJSON, &gr.Scanners)
	return &gr, err
}

func (s *PgPolicyStore) GetControlGroup(id string) (*ControlGroup, error) {
	var cg ControlGroup
	var settingsJSON []byte
	query := "SELECT id, name, customer_id, settings FROM control_groups WHERE id = $1"
	err := s.db.QueryRow(query, id).Scan(&cg.ID, &cg.Name, &cg.CustomerID, &settingsJSON)
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(settingsJSON, &cg)
	return &cg, err
}

func (s *PgPolicyStore) SavePolicy(p *AgentPolicy) error {
	rulesJSON, _ := json.Marshal(p.Rules)
	customerID := p.CustomerID
	if customerID == "" {
		return fmt.Errorf("cannot save policy without customer_id (id: %s)", p.ID)
	}
	// W1.10 — auto-attach the customer's default guardrail when a policy is
	// saved without an explicit one. This is the policy-save half of "cannot
	// be configured away": every persisted policy carries SOME guardrail_id,
	// so the proxy's Layer 1 sweep can never silently skip. The proxy's
	// eval-time fallback in handler_agent_action.go is the defense-in-depth
	// belt-and-suspenders if a row somehow lands here with no guardrail.
	//
	// The default guardrail id format matches customer.Store.DefaultGuardrailID
	// (`kernel_default_<customer_id>`). Backfilled for existing customers by
	// migration 000024; created in the same tx as the customer by
	// CreateCustomer. Mutating p.GuardrailID in place is fine — caller has the
	// reference but the explicit-vs-default distinction is purely a UX
	// concern at policy-creation time, not a persistence concern.
	if p.GuardrailID == "" {
		p.GuardrailID = "kernel_default_" + customerID
	}
	// guardrail_id and control_id are nullable FK columns. An empty Go string
	// must be persisted as SQL NULL, not as the literal '' — otherwise the FK
	// constraint fails (no guardrail/control with id ''). This is the symmetric
	// inverse of the sql.NullString read-path pattern.
	guardrailID := nullableString(p.GuardrailID)
	controlID := nullableString(p.ControlID)
	workspaceID := nullableString(p.WorkspaceID)
	// W1.11 — `regulatory_refs` is TEXT[] NOT NULL DEFAULT '{}'. Use pq.Array
	// so a nil slice persists as `{}` not NULL.
	regRefs := p.RegulatoryRefs
	if regRefs == nil {
		regRefs = []string{}
	}
	// Defense-in-depth tenant isolation: scope the ON CONFLICT update to the
	// SAME customer. If a policy with this id already exists under a DIFFERENT
	// customer_id, the WHERE makes the upsert a no-op (0 rows) instead of
	// reassigning ownership / overwriting another tenant's policy. We then
	// treat 0 rows-affected as a hard error. Same-customer upserts and fresh
	// inserts are unaffected (both touch exactly 1 row). This backstops the
	// handler-layer ownership check.
	query := `
		INSERT INTO policies (id, name, customer_id, workspace_id, agent_id, guardrail_id, control_id, rules_json, encryption_enabled, regulatory_refs)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			customer_id = EXCLUDED.customer_id,
			workspace_id = EXCLUDED.workspace_id,
			agent_id = EXCLUDED.agent_id,
			guardrail_id = EXCLUDED.guardrail_id,
			control_id = EXCLUDED.control_id,
			rules_json = EXCLUDED.rules_json,
			encryption_enabled = EXCLUDED.encryption_enabled,
			regulatory_refs = EXCLUDED.regulatory_refs
		WHERE policies.customer_id = EXCLUDED.customer_id
	`
	res, err := s.db.Exec(query, p.ID, p.Name, customerID, workspaceID, p.AgentID, guardrailID, controlID, rulesJSON, p.EncryptionEnabled, pq.Array(regRefs))
	if err != nil {
		return err
	}
	if n, raErr := res.RowsAffected(); raErr == nil && n == 0 {
		// A conflicting id owned by another customer was blocked by the WHERE.
		return fmt.Errorf("policy %s is owned by a different customer; refusing cross-tenant overwrite", p.ID)
	}
	return nil
}

// nullableString is the policy-package local alias for database.NullString.
// Kept as a thin wrapper because the lessons.md doc references this name and
// the call sites inside this file are dense — switching them all to the
// qualified name would obscure the SavePolicy SQL. New code should call
// database.NullString directly.
func nullableString(s string) sql.NullString {
	return database.NullString(s)
}

func (s *PgPolicyStore) SaveGuardrail(gr *GuardrailSet) error {
	settingsJSON, _ := json.Marshal(gr.Scanners)
	customerID := gr.CustomerID
	if customerID == "" {
		return fmt.Errorf("cannot save guardrail without customer_id (id: %s)", gr.ID)
	}
	query := `
		INSERT INTO guardrails (id, name, customer_id, settings)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			customer_id = EXCLUDED.customer_id,
			settings = EXCLUDED.settings
	`
	_, err := s.db.Exec(query, gr.ID, gr.Name, customerID, settingsJSON)
	return err
}

func (s *PgPolicyStore) SaveControlGroup(cg *ControlGroup) error {
	settingsJSON, _ := json.Marshal(cg)
	customerID := cg.CustomerID
	if customerID == "" {
		return fmt.Errorf("cannot save control group without customer_id (id: %s)", cg.ID)
	}
	query := `
		INSERT INTO control_groups (id, name, customer_id, settings)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			customer_id = EXCLUDED.customer_id,
			settings = EXCLUDED.settings
	`
	_, err := s.db.Exec(query, cg.ID, cg.Name, customerID, settingsJSON)
	return err
}

func (s *PgPolicyStore) AttachPolicy(agentID, policyID string) error {
	_, err := s.db.Exec("INSERT INTO agent_policies (agent_id, policy_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", agentID, policyID)
	return err
}

func (s *PgPolicyStore) DetachPolicy(agentID, policyID string) error {
	_, err := s.db.Exec("DELETE FROM agent_policies WHERE agent_id = $1 AND policy_id = $2", agentID, policyID)
	return err
}

func (s *PgPolicyStore) ListPoliciesForAgent(agentID string) ([]*AgentPolicy, error) {
	query := `
		SELECT p.id, p.name, p.customer_id, p.workspace_id, p.agent_id, p.guardrail_id, p.control_id, p.rules_json, p.encryption_enabled, p.regulatory_refs
		FROM policies p
		JOIN agent_policies ap ON p.id = ap.policy_id
		WHERE ap.agent_id = $1
	`
	rows, err := s.db.Query(query, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*AgentPolicy
	for rows.Next() {
		var p AgentPolicy
		var rulesJSON []byte
		var guardrailID, controlID, workspaceID sql.NullString
		var regRefs pq.StringArray
		if err := rows.Scan(&p.ID, &p.Name, &p.CustomerID, &workspaceID, &p.AgentID, &guardrailID, &controlID, &rulesJSON, &p.EncryptionEnabled, &regRefs); err == nil {
			if workspaceID.Valid {
				p.WorkspaceID = workspaceID.String
			}
			p.GuardrailID = guardrailID.String
			p.ControlID = controlID.String
			p.RegulatoryRefs = []string(regRefs)
			json.Unmarshal(rulesJSON, &p.Rules)
			list = append(list, &p)
		}
	}
	return list, nil
}

func (s *PgPolicyStore) ListPoliciesByCustomer(customerID string) ([]*AgentPolicy, error) {
	rows, err := s.db.Query("SELECT id, name, customer_id, workspace_id, agent_id, guardrail_id, control_id, rules_json, encryption_enabled, regulatory_refs FROM policies WHERE customer_id = $1 ORDER BY name", customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*AgentPolicy
	for rows.Next() {
		var p AgentPolicy
		var rulesJSON []byte
		var guardrailID, controlID, workspaceID sql.NullString
		var regRefs pq.StringArray
		if err := rows.Scan(&p.ID, &p.Name, &p.CustomerID, &workspaceID, &p.AgentID, &guardrailID, &controlID, &rulesJSON, &p.EncryptionEnabled, &regRefs); err == nil {
			if workspaceID.Valid {
				p.WorkspaceID = workspaceID.String
			}
			p.GuardrailID = guardrailID.String
			p.ControlID = controlID.String
			p.RegulatoryRefs = []string(regRefs)
			json.Unmarshal(rulesJSON, &p.Rules)
			list = append(list, &p)
		}
	}
	return list, nil
}

func (s *PgPolicyStore) ListGuardrailsByCustomer(customerID string) ([]*GuardrailSet, error) {
	rows, err := s.db.Query("SELECT id, name, customer_id, settings FROM guardrails WHERE customer_id = $1 ORDER BY name", customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*GuardrailSet
	for rows.Next() {
		var gr GuardrailSet
		var settingsJSON []byte
		if err := rows.Scan(&gr.ID, &gr.Name, &gr.CustomerID, &settingsJSON); err == nil {
			json.Unmarshal(settingsJSON, &gr.Scanners)
			list = append(list, &gr)
		}
	}
	return list, nil
}

func (s *PgPolicyStore) ListControlGroupsByCustomer(customerID string) ([]*ControlGroup, error) {
	rows, err := s.db.Query("SELECT id, name, customer_id, settings FROM control_groups WHERE customer_id = $1 ORDER BY name", customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*ControlGroup
	for rows.Next() {
		var cg ControlGroup
		var settingsJSON []byte
		if err := rows.Scan(&cg.ID, &cg.Name, &cg.CustomerID, &settingsJSON); err == nil {
			json.Unmarshal(settingsJSON, &cg)
			list = append(list, &cg)
		}
	}
	return list, nil
}
