package audit

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/onkernel/kernel/internal/actioncontext"
	"github.com/onkernel/kernel/internal/database"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/owasp"
)

type PgAuditStore struct {
	db    *sql.DB
	chain *ChainComputer // W2.1 — per-customer tamper-evident hash chain. nil = legacy mode (chain columns NULL).
}

func NewPgAuditStore(db *sql.DB) *PgAuditStore {
	return &PgAuditStore{db: db}
}

// SetChainComputer wires the W2.1 hash chain. Called once at boot from
// proxy.BuildProxyHandler after KERNEL_AUDIT_SIGNING_KEY_PRIVATE is loaded.
// A nil computer (or one constructed with a nil signer) leaves chain columns
// NULL on every write — useful for tests + dev environments that haven't
// configured the signing key.
func (s *PgAuditStore) SetChainComputer(c *ChainComputer) {
	s.chain = c
}

// VerifyChain verifies the customer's tamper-evident audit chain, returning the
// 1-based seq of the first bad row, or -1 if the chain is intact. Delegates to
// the configured chain computer. Errors if no chain computer/signer is wired
// (so a compliance attestation is never silently "intact" without crypto).
func (s *PgAuditStore) VerifyChain(customerID string) (int64, error) {
	if s.chain == nil {
		return -1, fmt.Errorf("audit: no chain computer configured; cannot verify chain")
	}
	return s.chain.VerifyChain(s.db, customerID)
}

// SigningKeyFingerprint returns the short fingerprint of the audit signing key
// (SHA-256 of the public PEM, hex, first 16 chars) for report attestations.
func (s *PgAuditStore) SigningKeyFingerprint() (string, error) {
	if s.chain == nil {
		return "", fmt.Errorf("audit: no chain computer configured")
	}
	return s.chain.SigningKeyFingerprint()
}

// ChainRowCount returns how many signed (chain_seq IS NOT NULL) rows the
// customer has — i.e. the size of the verifiable chain. Used to report
// rows_verified in an attestation when the chain is intact.
func (s *PgAuditStore) ChainRowCount(customerID string) (int, error) {
	var n int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM audit_events WHERE customer_id = $1 AND chain_seq IS NOT NULL`,
		customerID,
	).Scan(&n)
	return n, err
}

func (s *PgAuditStore) LogEvent(entry AuditEntry) error {
	if entry.ID == "" {
		entry.ID = uuid.New().String()
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	// W2.1 — unify the timestamp used in the chain hash with the one stored
	// in created_at. Three pitfalls to navigate:
	//
	//   1. Two separate time.Now() calls drift by microseconds → write-time
	//      hash uses one value, read-time canonical uses another → false
	//      tamper alert. Solution: compute once, use everywhere.
	//   2. audit_events.created_at is `TIMESTAMP` (no time zone). Postgres
	//      strips TZ on INSERT; lib/pq returns the time in UTC on SELECT.
	//      If we write a local-TZ string into entry.Timestamp but store the
	//      stripped time in created_at, the verifier's read+reformat
	//      produces a UTC string ≠ local string → false tamper. Solution:
	//      normalize to UTC throughout.
	//   3. RFC3339 has second precision; the time.Time from time.Now() has
	//      nanoseconds. Round-trip through string format truncates;
	//      Postgres TIMESTAMP can store microseconds. Solution: truncate
	//      to second precision on both sides so format → store → read →
	//      format is exact.
	//
	// Lessons captured: any column that participates in a hash chain must
	// be written + read through the SAME canonicalization. Mismatches in
	// any of TZ / precision / format silently produce "tamper" alerts.
	canonicalTime, parseErr := time.Parse(time.RFC3339, entry.Timestamp)
	if parseErr != nil {
		canonicalTime = time.Now()
		entry.Timestamp = canonicalTime.UTC().Format(time.RFC3339)
	}
	canonicalTime = canonicalTime.UTC().Truncate(time.Second)
	// Re-normalize the canonical string in case the caller gave us a
	// local-TZ value — chain hash uses entry.Timestamp, must match what the
	// verifier will reconstruct from created_at.
	entry.Timestamp = canonicalTime.Format(time.RFC3339)

	// Auto-populate enforcement references if not already set
	if len(entry.References) == 0 {
		resultStr := fmt.Sprintf("%v", entry.Result)
		entry.References = owasp.GetEnforcementReferences(string(entry.Event), entry.Action, resultStr)
	}

	resultJson, _ := json.Marshal(entry.Result)
	tagsJson, _ := json.Marshal(entry.Tags)
	refsJson, _ := json.Marshal(entry.References)

	// ADR-0002 — structured rationale persists to the nullable `rationale`
	// JSONB column. nil pointer → nil []byte → SQL NULL via lib/pq.
	var rationaleJson []byte
	if entry.Rationale != nil {
		rationaleJson, _ = json.Marshal(entry.Rationale)
	}

	// ADR-0004 — per-action context persists to the nullable `context` JSONB
	// column. Same nil → NULL handling as rationale.
	var contextJson []byte
	if entry.Context != nil {
		contextJson, _ = json.Marshal(entry.Context)
	}

	// W1.11 — regulatory_anchor is TEXT[] NOT NULL DEFAULT '{}'. Nil slice
	// persists as `{}` via pq.Array.
	regAnchor := entry.RegulatoryAnchor
	if regAnchor == nil {
		regAnchor = []string{}
	}

	// GOV-V-01 — fingerprint_inputs is a nullable JSONB column carrying the
	// canonical material JSON (already valid JSON). nil/empty → SQL NULL, same
	// nil → NULL handling as rationale/context. approved_fingerprint (BYTEA)
	// passes its []byte directly below; nil → NULL.
	var fingerprintInputs []byte
	if len(entry.FingerprintInputs) > 0 {
		fingerprintInputs = entry.FingerprintInputs
	}

	// W2.1 — compute hash chain + Ed25519 signature inside the same
	// transaction as the INSERT. Skip cleanly (NULLs) if no chain computer
	// is configured OR if the entry has no customer_id (system events).
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("audit: begin tx: %w", err)
	}
	defer tx.Rollback() // no-op after Commit; safe to defer

	var chainSeq sql.NullInt64
	var chainHash, entrySignature []byte
	if s.chain != nil {
		seq, hash, sig, chainErr := s.chain.ComputeAndAppend(tx, entry)
		if chainErr == nil {
			chainSeq = sql.NullInt64{Int64: seq, Valid: true}
			chainHash = hash
			entrySignature = sig
		} else if chainErr != sql.ErrTxDone {
			// sql.ErrTxDone is the documented "skip chain" sentinel. Any
			// other error is real — surface it.
			return fmt.Errorf("audit chain compute: %w", chainErr)
		}
	}

	if _, err = tx.Exec(`
		INSERT INTO audit_events
		(id, customer_id, workspace_id, chain_id, agent_id, event, verdict, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, chain_seq, chain_hash, entry_signature, rationale, context, created_at, parent_audit_id, approved_fingerprint, fingerprint_inputs, parent_agent_id, delegation_depth)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
	`,
		entry.ID, entry.CustomerID, database.NullString(entry.WorkspaceID), entry.ChainID, entry.AgentID, entry.Event, "", entry.Action,
		entry.Amount, entry.Currency, entry.ReasoningTrace, resultJson, tagsJson, refsJson,
		entry.DecisionSource, entry.Approver, pq.Array(regAnchor), chainSeq, chainHash, entrySignature, rationaleJson, contextJson, canonicalTime,
		database.NullString(entry.ParentAuditID), entry.ApprovedFingerprint, fingerprintInputs,
		database.NullString(entry.ParentAgentID), entry.DelegationDepth,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// ToggleTag adds or removes a tag on an audit event in the database.
func (s *PgAuditStore) ToggleTag(id, tag string) error {
	// Fetch current tags
	var tagsJson []byte
	err := s.db.QueryRow("SELECT COALESCE(tags, '[]'::jsonb) FROM audit_events WHERE id = $1", id).Scan(&tagsJson)
	if err != nil {
		return err
	}

	var tags []string
	json.Unmarshal(tagsJson, &tags)

	// Toggle
	found := false
	for i, t := range tags {
		if t == tag {
			tags = append(tags[:i], tags[i+1:]...)
			found = true
			break
		}
	}
	if !found {
		tags = append(tags, tag)
	}

	newTagsJson, _ := json.Marshal(tags)
	_, err = s.db.Exec("UPDATE audit_events SET tags = $1 WHERE id = $2", newTagsJson, id)
	return err
}

func (s *PgAuditStore) GetByID(id string) (AuditEntry, bool) {
	var e AuditEntry
	var resultJson, tagsJson, refsJson, rationaleJson, contextJson []byte
	var t time.Time
	var amount sql.NullFloat64
	var currency, reasoningTrace, chainID, decisionSource, approver, scannedCustomerID, workspaceID, parentAuditID, parentAgentID sql.NullString
	var regAnchor pq.StringArray
	var delegationDepth sql.NullInt64

	err := s.db.QueryRow(`
		SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, rationale, context, created_at, parent_audit_id, parent_agent_id, delegation_depth
		FROM audit_events WHERE id = $1
	`, id).Scan(&e.ID, &scannedCustomerID, &workspaceID, &chainID, &e.AgentID, &e.Event, &e.Action, &amount, &currency, &reasoningTrace, &resultJson, &tagsJson, &refsJson, &decisionSource, &approver, &regAnchor, &rationaleJson, &contextJson, &t, &parentAuditID, &parentAgentID, &delegationDepth)

	if err != nil {
		return AuditEntry{}, false
	}
	if parentAgentID.Valid {
		e.ParentAgentID = parentAgentID.String
	}
	if delegationDepth.Valid {
		e.DelegationDepth = int(delegationDepth.Int64)
	}

	e.Timestamp = t.Format(time.RFC3339)
	if scannedCustomerID.Valid {
		e.CustomerID = scannedCustomerID.String
	}
	if workspaceID.Valid {
		e.WorkspaceID = workspaceID.String
	}
	e.RegulatoryAnchor = []string(regAnchor)
	if chainID.Valid {
		e.ChainID = chainID.String
	}
	if amount.Valid {
		e.Amount = amount.Float64
	}
	if currency.Valid {
		e.Currency = currency.String
	}
	if reasoningTrace.Valid {
		e.ReasoningTrace = reasoningTrace.String
	}
	if decisionSource.Valid {
		e.DecisionSource = decisionSource.String
	}
	if approver.Valid {
		e.Approver = approver.String
	}

	if len(resultJson) > 0 {
		json.Unmarshal(resultJson, &e.Result)
	}
	if len(tagsJson) > 0 {
		json.Unmarshal(tagsJson, &e.Tags)
	}
	if len(refsJson) > 0 && string(refsJson) != "null" {
		json.Unmarshal(refsJson, &e.References)
	}
	e.Rationale = unmarshalRationale(rationaleJson)
	e.Context = unmarshalContext(contextJson)
	if parentAuditID.Valid {
		e.ParentAuditID = parentAuditID.String
	}

	return e, true
}

// unmarshalRationale decodes the rationale JSONB column back into the
// structured pointer, returning nil for SQL NULL / empty / literal "null".
func unmarshalRationale(b []byte) *governance.Rationale {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var r governance.Rationale
	if err := json.Unmarshal(b, &r); err != nil {
		return nil
	}
	return &r
}

// unmarshalContext decodes the context JSONB column back into the structured
// pointer, returning nil for SQL NULL / empty / literal "null".
func unmarshalContext(b []byte) *actioncontext.Context {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var c actioncontext.Context
	if err := json.Unmarshal(b, &c); err != nil {
		return nil
	}
	return &c
}

func (s *PgAuditStore) List(customerID string) ([]AuditEntry, error) {
	return s.list(customerID, nil)
}

// ListWithAnchors filters the customer's audit events by regulatory_anchor
// using OR semantics: any audit row whose anchor set overlaps with ANY of
// the requested anchors matches. Empty `anchors` collapses to the existing
// `List(customerID)` behavior. The GIN index in migration 000025 makes the
// PostgreSQL `&&` array-overlap operator O(log N).
//
// OR semantics rationale: regulator export use case is "give me everything
// under article 12 OR article 14 OR DORA 11" — auditors want the union, not
// the (almost-always-empty) intersection. Locked per Tuesday standup.
// (Sprint 04: phrasing corrected from "DORA 17" — Art. 17 is incident
//
//	reporting; Art. 11 is the ICT risk-management framework anchor.)
func (s *PgAuditStore) ListWithAnchors(customerID string, anchors []string) ([]AuditEntry, error) {
	if len(anchors) == 0 {
		return s.List(customerID)
	}
	return s.list(customerID, anchors)
}

// list is the shared underlying query. `anchors == nil` means "no anchor
// filter"; otherwise applies the `&&` overlap test with the provided set.
func (s *PgAuditStore) list(customerID string, anchors []string) ([]AuditEntry, error) {
	var rows *sql.Rows
	var err error
	if anchors == nil {
		rows, err = s.db.Query(`
			SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, rationale, context, created_at, parent_audit_id
			FROM audit_events WHERE customer_id = $1
			ORDER BY created_at DESC LIMIT 100
		`, customerID)
	} else {
		rows, err = s.db.Query(`
			SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, rationale, context, created_at, parent_audit_id
			FROM audit_events
			WHERE customer_id = $1 AND regulatory_anchor && $2
			ORDER BY created_at DESC LIMIT 100
		`, customerID, pq.Array(anchors))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var resultJson, tagsJson, refsJson, rationaleJson, contextJson []byte
		var t time.Time
		var amount sql.NullFloat64
		var currency, reasoningTrace, chainID, scannedCustomerID, workspaceID, decisionSource, approver, parentAuditID sql.NullString
		var regAnchor pq.StringArray

		err := rows.Scan(&e.ID, &scannedCustomerID, &workspaceID, &chainID, &e.AgentID, &e.Event, &e.Action, &amount, &currency, &reasoningTrace, &resultJson, &tagsJson, &refsJson, &decisionSource, &approver, &regAnchor, &rationaleJson, &contextJson, &t, &parentAuditID)
		if err != nil {
			continue
		}

		e.Timestamp = t.Format(time.RFC3339)
		if scannedCustomerID.Valid {
			e.CustomerID = scannedCustomerID.String
		}
		if workspaceID.Valid {
			e.WorkspaceID = workspaceID.String
		}
		e.RegulatoryAnchor = []string(regAnchor)
		if chainID.Valid {
			e.ChainID = chainID.String
		}
		if amount.Valid {
			e.Amount = amount.Float64
		}
		if currency.Valid {
			e.Currency = currency.String
		}
		if reasoningTrace.Valid {
			e.ReasoningTrace = reasoningTrace.String
		}
		if decisionSource.Valid {
			e.DecisionSource = decisionSource.String
		}
		if approver.Valid {
			e.Approver = approver.String
		}
		if parentAuditID.Valid {
			e.ParentAuditID = parentAuditID.String
		}

		if len(resultJson) > 0 {
			json.Unmarshal(resultJson, &e.Result)
		}
		if len(tagsJson) > 0 {
			json.Unmarshal(tagsJson, &e.Tags)
		}
		if len(refsJson) > 0 && string(refsJson) != "null" {
			json.Unmarshal(refsJson, &e.References)
		}
		e.Rationale = unmarshalRationale(rationaleJson)
		e.Context = unmarshalContext(contextJson)

		entries = append(entries, e)
	}
	return entries, nil
}

// ListByChain returns every audit event for a single chain (task), in
// chronological order, scoped to the owning customer. Customer scoping is
// enforced in the WHERE clause: a caller asking for another tenant's chain_id
// gets an empty result, never another customer's rows. Used by the compliance
// export (GET /api/audit/report?scope=task). No LIMIT — a task report must
// contain the whole chain, and a single task's event count is bounded.
func (s *PgAuditStore) ListByChain(customerID, chainID string) ([]AuditEntry, error) {
	rows, err := s.db.Query(`
		SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, rationale, context, created_at, parent_audit_id
		FROM audit_events
		WHERE customer_id = $1 AND chain_id = $2
		ORDER BY created_at ASC
	`, customerID, chainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		e, scanErr := scanAuditRow(rows)
		if scanErr != nil {
			continue
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// ChainFrom returns the delegation/reconciliation subtree rooted at rootID: the
// root row plus every row transitively linked to it via parent_audit_id —
// delegated child decisions (A2A, W4.2) AND execution_reconciled rows
// (GOV-V-01). Unlike the other read paths it also carries parent_agent_id +
// delegation_depth, which is the whole point of the chain view.
//
// Customer scoping is pinned in BOTH the anchor row and the recursive term, so
// the walk can NEVER cross a tenant boundary: a caller asking for another
// tenant's root — or a root that doesn't exist — gets an empty slice, never
// another customer's rows (no existence fingerprinting, lessons.md #53). Rows
// come back breadth-first (chain_level, then created_at); the caller rebuilds
// the tree from parent_audit_id. A defensive depth bound (64, well above the
// delegation cap of 10) guards against pathological linkage.
func (s *PgAuditStore) ChainFrom(customerID, rootID string) ([]AuditEntry, error) {
	rows, err := s.db.Query(`
		WITH RECURSIVE chain AS (
			SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency,
			       reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver,
			       regulatory_anchor, rationale, context, created_at, parent_audit_id, parent_agent_id,
			       delegation_depth, 0 AS chain_level
			FROM audit_events
			WHERE id = $1 AND customer_id = $2
			UNION ALL
			SELECT ae.id, ae.customer_id, ae.workspace_id, ae.chain_id, ae.agent_id, ae.event, ae.action,
			       ae.amount, ae.currency, ae.reasoning_trace, ae.result_json, ae.tags, ae.enforcement_refs,
			       ae.decision_source, ae.approver, ae.regulatory_anchor, ae.rationale, ae.context,
			       ae.created_at, ae.parent_audit_id, ae.parent_agent_id, ae.delegation_depth, c.chain_level + 1
			FROM audit_events ae
			JOIN chain c ON ae.parent_audit_id = c.id
			WHERE ae.customer_id = $2 AND c.chain_level < 64
		)
		SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency,
		       reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver,
		       regulatory_anchor, rationale, context, created_at, parent_audit_id, parent_agent_id, delegation_depth
		FROM chain
		ORDER BY chain_level ASC, created_at ASC
	`, rootID, customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var resultJson, tagsJson, refsJson, rationaleJson, contextJson []byte
		var t time.Time
		var amount sql.NullFloat64
		var currency, reasoningTrace, chainID, scannedCustomerID, workspaceID, decisionSource, approver, parentAuditID, parentAgentID sql.NullString
		var regAnchor pq.StringArray
		var delegationDepth sql.NullInt64

		if err := rows.Scan(&e.ID, &scannedCustomerID, &workspaceID, &chainID, &e.AgentID, &e.Event, &e.Action, &amount, &currency, &reasoningTrace, &resultJson, &tagsJson, &refsJson, &decisionSource, &approver, &regAnchor, &rationaleJson, &contextJson, &t, &parentAuditID, &parentAgentID, &delegationDepth); err != nil {
			continue
		}

		e.Timestamp = t.Format(time.RFC3339)
		if scannedCustomerID.Valid {
			e.CustomerID = scannedCustomerID.String
		}
		if workspaceID.Valid {
			e.WorkspaceID = workspaceID.String
		}
		e.RegulatoryAnchor = []string(regAnchor)
		if chainID.Valid {
			e.ChainID = chainID.String
		}
		if amount.Valid {
			e.Amount = amount.Float64
		}
		if currency.Valid {
			e.Currency = currency.String
		}
		if reasoningTrace.Valid {
			e.ReasoningTrace = reasoningTrace.String
		}
		if decisionSource.Valid {
			e.DecisionSource = decisionSource.String
		}
		if approver.Valid {
			e.Approver = approver.String
		}
		if parentAuditID.Valid {
			e.ParentAuditID = parentAuditID.String
		}
		if parentAgentID.Valid {
			e.ParentAgentID = parentAgentID.String
		}
		if delegationDepth.Valid {
			e.DelegationDepth = int(delegationDepth.Int64)
		}
		if len(resultJson) > 0 {
			json.Unmarshal(resultJson, &e.Result)
		}
		if len(tagsJson) > 0 {
			json.Unmarshal(tagsJson, &e.Tags)
		}
		if len(refsJson) > 0 && string(refsJson) != "null" {
			json.Unmarshal(refsJson, &e.References)
		}
		e.Rationale = unmarshalRationale(rationaleJson)
		e.Context = unmarshalContext(contextJson)

		entries = append(entries, e)
	}
	return entries, nil
}

// ListByCustomerRange returns the customer's audit events in [from, to)
// (chronological ASC), capped at `limit` rows to bound a regulatory export.
// Customer scoping lives in the WHERE clause, so a caller can only ever read
// their own trail. Used by the regulatory compliance exports
// (GET /api/audit/report?format=gdpr|eu_ai_act|dora).
func (s *PgAuditStore) ListByCustomerRange(customerID string, from, to time.Time, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 10000
	}
	rows, err := s.db.Query(`
		SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, rationale, context, created_at, parent_audit_id
		FROM audit_events
		WHERE customer_id = $1 AND created_at >= $2 AND created_at < $3
		ORDER BY created_at ASC
		LIMIT $4
	`, customerID, from.UTC(), to.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		e, scanErr := scanAuditRow(rows)
		if scanErr != nil {
			continue
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// ListByAgentDate returns every audit event for one agent on one UTC calendar
// day, chronological, scoped to the owning customer. `date` is YYYY-MM-DD; the
// window is [date 00:00, date+1 00:00) in the DB's (UTC) timestamp space —
// created_at is stored UTC-truncated by LogEvent, so a naive date comparison
// is correct. Customer scoping lives in the WHERE clause, so a caller asking
// for another tenant's agent gets an empty result. Used by the compliance
// export (GET /api/audit/report?scope=agent).
func (s *PgAuditStore) ListByAgentDate(customerID, agentID, date string) ([]AuditEntry, error) {
	rows, err := s.db.Query(`
		SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, rationale, context, created_at, parent_audit_id
		FROM audit_events
		WHERE customer_id = $1 AND agent_id = $2
		  AND created_at >= $3::date
		  AND created_at <  ($3::date + INTERVAL '1 day')
		ORDER BY created_at ASC
	`, customerID, agentID, date)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		e, scanErr := scanAuditRow(rows)
		if scanErr != nil {
			continue
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// scanAuditRow decodes one audit_events row into an AuditEntry. The SELECT
// column order must match the Scan order. Shared by the report read path.
func scanAuditRow(rows *sql.Rows) (AuditEntry, error) {
	var e AuditEntry
	var resultJson, tagsJson, refsJson, rationaleJson, contextJson []byte
	var t time.Time
	var amount sql.NullFloat64
	var currency, reasoningTrace, chainID, scannedCustomerID, workspaceID, decisionSource, approver, parentAuditID sql.NullString
	var regAnchor pq.StringArray

	if err := rows.Scan(&e.ID, &scannedCustomerID, &workspaceID, &chainID, &e.AgentID, &e.Event, &e.Action, &amount, &currency, &reasoningTrace, &resultJson, &tagsJson, &refsJson, &decisionSource, &approver, &regAnchor, &rationaleJson, &contextJson, &t, &parentAuditID); err != nil {
		return AuditEntry{}, err
	}

	e.Timestamp = t.Format(time.RFC3339)
	if scannedCustomerID.Valid {
		e.CustomerID = scannedCustomerID.String
	}
	if workspaceID.Valid {
		e.WorkspaceID = workspaceID.String
	}
	e.RegulatoryAnchor = []string(regAnchor)
	if chainID.Valid {
		e.ChainID = chainID.String
	}
	if amount.Valid {
		e.Amount = amount.Float64
	}
	if currency.Valid {
		e.Currency = currency.String
	}
	if reasoningTrace.Valid {
		e.ReasoningTrace = reasoningTrace.String
	}
	if decisionSource.Valid {
		e.DecisionSource = decisionSource.String
	}
	if approver.Valid {
		e.Approver = approver.String
	}
	if len(resultJson) > 0 {
		json.Unmarshal(resultJson, &e.Result)
	}
	if len(tagsJson) > 0 {
		json.Unmarshal(tagsJson, &e.Tags)
	}
	if len(refsJson) > 0 && string(refsJson) != "null" {
		json.Unmarshal(refsJson, &e.References)
	}
	e.Rationale = unmarshalRationale(rationaleJson)
	e.Context = unmarshalContext(contextJson)
	if parentAuditID.Valid {
		e.ParentAuditID = parentAuditID.String
	}
	return e, nil
}

type KPIs struct {
	AllowCount        int `json:"allow_count"`
	DenyCount         int `json:"deny_count"`
	BlockedCount      int `json:"blocked_count"`
	RequireHumanCount int `json:"require_human_count"`
}

type GovernanceStats struct {
	LayerID    string `json:"layer_id"`
	UsageCount int    `json:"usage_count"`
}

// GetGlobalStats returns event-aggregate counts for the customer over the
// past `days` days. If workspaceID is non-empty, results are scoped to that
// workspace; empty string means "all workspaces" (back-compat for callers
// that don't yet know about workspace separation).
func (s *PgAuditStore) GetGlobalStats(customerID, workspaceID string, days int) (map[string]int, error) {
	interval := fmt.Sprintf("%d days", days)
	query := `
		SELECT event, COUNT(*)
		FROM audit_events
		WHERE customer_id = $1 AND created_at >= NOW() - $2::interval`
	args := []interface{}{customerID, interval}
	if workspaceID != "" {
		query += ` AND workspace_id = $3`
		args = append(args, workspaceID)
	}
	query += ` GROUP BY event`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := map[string]int{
		"allow":   0,
		"deny":    0,
		"blocked": 0,
		"human":   0,
	}
	for rows.Next() {
		var event string
		var count int
		if err := rows.Scan(&event, &count); err == nil {
			switch Event(event) {
			case EventActionExecuted, EventTokenIssued, EventApproved:
				stats["allow"] += count
			case EventRejected:
				stats["deny"] += count
			case EventPolicyDenial, EventTokenDenied, EventCircuitTrip, EventIntentDrift, EventAnomaly, EventBlocked:
				stats["blocked"] += count
			case EventEscalated:
				stats["human"] += count
			}
		}
	}
	return stats, nil
}

type DailyVolume struct {
	Date  string `json:"date"`
	Allow int    `json:"allow"`
	Deny  int    `json:"deny"`
	Human int    `json:"human"`
}

// GetDecisionVolume returns the per-hour (days<=1) or per-day (days>1)
// decision counts. Workspace-scoped if workspaceID is non-empty; else
// customer-wide.
func (s *PgAuditStore) GetDecisionVolume(customerID, workspaceID string, days int) ([]DailyVolume, error) {
	if days <= 1 {
		query := `
			SELECT
				TO_CHAR(created_at, 'HH24:00') as event_hour,
				event,
				COUNT(*) as count
			FROM audit_events
			WHERE customer_id = $1 AND created_at >= NOW() - INTERVAL '24 hours'`
		args := []interface{}{customerID}
		if workspaceID != "" {
			query += ` AND workspace_id = $2`
			args = append(args, workspaceID)
		}
		query += ` GROUP BY TO_CHAR(created_at, 'HH24:00'), event ORDER BY event_hour ASC`
		rows, err := s.db.Query(query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		volumeMap := make(map[string]*DailyVolume)
		for rows.Next() {
			var hour, event string
			var count int
			if err := rows.Scan(&hour, &event, &count); err == nil {
				if _, ok := volumeMap[hour]; !ok {
					volumeMap[hour] = &DailyVolume{Date: hour}
				}
				switch Event(event) {
				case EventActionExecuted, EventApproved:
					volumeMap[hour].Allow += count
				case EventPolicyDenial, EventRejected, EventBlocked:
					volumeMap[hour].Deny += count
				case EventEscalated:
					volumeMap[hour].Human += count
				}
			}
		}

		var results []DailyVolume
		now := time.Now()
		for i := 23; i >= 0; i-- {
			t := now.Add(time.Duration(-i) * time.Hour)
			hourStr := t.Format("15:00")
			if v, ok := volumeMap[hourStr]; ok {
				results = append(results, *v)
			} else {
				results = append(results, DailyVolume{Date: hourStr})
			}
		}
		return results, nil
	}

	interval := fmt.Sprintf("%d days", days)
	query := `
		SELECT
			DATE(created_at) as event_date,
			event,
			COUNT(*) as count
		FROM audit_events
		WHERE customer_id = $1 AND created_at >= NOW() - $2::interval`
	args := []interface{}{customerID, interval}
	if workspaceID != "" {
		query += ` AND workspace_id = $3`
		args = append(args, workspaceID)
	}
	query += ` GROUP BY DATE(created_at), event ORDER BY DATE(created_at) ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	volumeMap := make(map[string]*DailyVolume)
	for rows.Next() {
		var date time.Time
		var event string
		var count int
		if err := rows.Scan(&date, &event, &count); err == nil {
			dateStr := date.Format("2006-01-02")
			if _, ok := volumeMap[dateStr]; !ok {
				volumeMap[dateStr] = &DailyVolume{Date: dateStr}
			}
			switch Event(event) {
			case EventActionExecuted, EventApproved:
				volumeMap[dateStr].Allow += count
			case EventPolicyDenial, EventRejected, EventBlocked:
				volumeMap[dateStr].Deny += count
			case EventEscalated:
				volumeMap[dateStr].Human += count
			}
		}
	}

	var results []DailyVolume
	now := time.Now()
	for i := days - 1; i >= 0; i-- {
		t := now.AddDate(0, 0, -i)
		dateStr := t.Format("2006-01-02")
		if v, ok := volumeMap[dateStr]; ok {
			results = append(results, *v)
		} else {
			results = append(results, DailyVolume{Date: dateStr})
		}
	}
	return results, nil
}

func (s *PgAuditStore) GetGovernanceStats(customerID string) ([]GovernanceStats, error) {
	rows, err := s.db.Query(`
		SELECT event, COUNT(*)
		FROM audit_events
		WHERE customer_id = $1
		GROUP BY event
	`, customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	layerMap := map[string]string{
		string(EventPIIDetected):     "pii",
		string(EventSecretBlocked):   "secrets",
		string(EventBlocked):         "injection",
		"code_blocked":               "code",
		"exfil_blocked":              "exfil",
		string(EventCircuitTrip):     "breaker",
		string(EventControlBlocked):  "breaker",
		string(EventPolicyDenial):    "policy",
		string(EventIntentDrift):     "intent",
		string(EventAnomaly):         "guardrails",
		string(EventSecurityBlocked): "guardrails",
	}

	statsMap := make(map[string]int)
	for rows.Next() {
		var event string
		var count int
		if err := rows.Scan(&event, &count); err == nil {
			if layerID, ok := layerMap[event]; ok {
				statsMap[layerID] += count
			}
		}
	}

	var results []GovernanceStats
	for id, count := range statsMap {
		results = append(results, GovernanceStats{
			LayerID:    id,
			UsageCount: count,
		})
	}
	return results, nil
}

// ListAdminAudit returns admin-action audit entries across ALL customers.
// Used by the internal `/api/admin/audit` endpoint to give Jimmy + Hugo
// cross-session, cross-customer visibility into admin actions (activates,
// blocks, ceiling overrides). The standard `/api/audit` filters by JWT
// customer_id which doesn't work for admin events because they're logged
// against the *affected* customer, not the admin who performed them.
//
// Filters:
//   - approver: optional email. Empty string = all admins.
//   - since: lower bound on created_at. Caller defaults to 30d ago.
//   - limit: clamped to [1, 500], defaults to 100.
//
// Selects decision_source = 'admin' rows only. Ordered newest first.
func (s *PgAuditStore) ListAdminAudit(approver string, since time.Time, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.Query(`
		SELECT id, customer_id, workspace_id, chain_id, agent_id, event, action, amount, currency, reasoning_trace, result_json, tags, enforcement_refs, decision_source, approver, regulatory_anchor, rationale, context, created_at, parent_audit_id
		FROM audit_events
		WHERE decision_source = 'admin'
		  AND ($1 = '' OR approver = $1)
		  AND created_at >= $2
		ORDER BY created_at DESC
		LIMIT $3
	`, approver, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var resultJson, tagsJson, refsJson, rationaleJson, contextJson []byte
		var t time.Time
		var amount sql.NullFloat64
		var currency, reasoningTrace, chainID, scannedCustomerID, workspaceID, decisionSource, approverNS, parentAuditID sql.NullString
		var regAnchor pq.StringArray
		if err := rows.Scan(&e.ID, &scannedCustomerID, &workspaceID, &chainID, &e.AgentID, &e.Event, &e.Action, &amount, &currency, &reasoningTrace, &resultJson, &tagsJson, &refsJson, &decisionSource, &approverNS, &regAnchor, &rationaleJson, &contextJson, &t, &parentAuditID); err != nil {
			continue
		}
		e.Timestamp = t.Format(time.RFC3339)
		if scannedCustomerID.Valid {
			e.CustomerID = scannedCustomerID.String
		}
		if workspaceID.Valid {
			e.WorkspaceID = workspaceID.String
		}
		e.RegulatoryAnchor = []string(regAnchor)
		if chainID.Valid {
			e.ChainID = chainID.String
		}
		if amount.Valid {
			e.Amount = amount.Float64
		}
		if currency.Valid {
			e.Currency = currency.String
		}
		if reasoningTrace.Valid {
			e.ReasoningTrace = reasoningTrace.String
		}
		if decisionSource.Valid {
			e.DecisionSource = decisionSource.String
		}
		if approverNS.Valid {
			e.Approver = approverNS.String
		}
		if parentAuditID.Valid {
			e.ParentAuditID = parentAuditID.String
		}
		if len(resultJson) > 0 {
			json.Unmarshal(resultJson, &e.Result)
		}
		if len(tagsJson) > 0 {
			json.Unmarshal(tagsJson, &e.Tags)
		}
		if len(refsJson) > 0 && string(refsJson) != "null" {
			json.Unmarshal(refsJson, &e.References)
		}
		e.Rationale = unmarshalRationale(rationaleJson)
		e.Context = unmarshalContext(contextJson)
		entries = append(entries, e)
	}
	return entries, nil
}

// StreamRow is the projection the Sprint 03 §6 SIEM NDJSON endpoint serves.
// Surfaces only the fields the briefing fixes; hash chain columns are
// excluded so the projection is read-only by construction.
type StreamRow struct {
	ID          string                 `json:"id"`
	CustomerID  string                 `json:"customer_id"`
	WorkspaceID string                 `json:"workspace_id,omitempty"`
	ChainID     string                 `json:"chain_id,omitempty"`
	ChainSeq    int64                  `json:"chain_seq"`
	AgentID     string                 `json:"agent_id,omitempty"`
	Event       string                 `json:"event"`
	Verdict     string                 `json:"verdict,omitempty"`
	Action      string                 `json:"action,omitempty"`
	Amount      float64                `json:"amount,omitempty"`
	Currency    string                 `json:"currency,omitempty"`
	Rationale   *governance.Rationale  `json:"rationale,omitempty"`
	Context     *actioncontext.Context `json:"context,omitempty"`
	Timestamp   string                 `json:"timestamp"`
}

// ListForStream serves the SIEM NDJSON endpoint. Returns the next page of
// audit rows for `customerID` whose (chain_seq, id) sort key is strictly
// greater than (afterSeq, afterID). limit is clamped by the caller.
//
// CRITICAL — cross-tenant safety: WHERE clause pins customer_id = $1. A
// forged cursor referencing another customer's chain_seq filters only
// WITHIN the caller's customer scope — never leaks rows. Returning 0 rows
// (rather than 4xx) is intentional: distinguishing valid-cursor-no-rows
// from cursor-from-another-tenant would leak chain depth via status code.
// `chain_seq IS NOT NULL` excludes legacy / system rows.
func (s *PgAuditStore) ListForStream(customerID string, afterSeq int64, afterID string, limit int) ([]StreamRow, error) {
	rows, err := s.db.Query(`
		SELECT id, customer_id, workspace_id, chain_id, chain_seq, agent_id, event, verdict, action, amount, currency, rationale, context, created_at
		FROM audit_events
		WHERE customer_id = $1
		  AND chain_seq IS NOT NULL
		  AND (chain_seq > $2 OR (chain_seq = $2 AND id > $3))
		ORDER BY chain_seq ASC, id ASC
		LIMIT $4
	`, customerID, afterSeq, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]StreamRow, 0, limit)
	for rows.Next() {
		var r StreamRow
		var workspaceID, chainID, verdict, action, currency sql.NullString
		var amount sql.NullFloat64
		var chainSeq sql.NullInt64
		var rationaleJson, contextJson []byte
		var t time.Time
		if err := rows.Scan(&r.ID, &r.CustomerID, &workspaceID, &chainID, &chainSeq, &r.AgentID, &r.Event, &verdict, &action, &amount, &currency, &rationaleJson, &contextJson, &t); err != nil {
			continue
		}
		if workspaceID.Valid {
			r.WorkspaceID = workspaceID.String
		}
		if chainID.Valid {
			r.ChainID = chainID.String
		}
		if chainSeq.Valid {
			r.ChainSeq = chainSeq.Int64
		}
		if verdict.Valid {
			r.Verdict = verdict.String
		}
		if action.Valid {
			r.Action = action.String
		}
		if amount.Valid {
			r.Amount = amount.Float64
		}
		if currency.Valid {
			r.Currency = currency.String
		}
		r.Rationale = unmarshalRationale(rationaleJson)
		r.Context = unmarshalContext(contextJson)
		r.Timestamp = t.UTC().Format(time.RFC3339)
		out = append(out, r)
	}
	return out, nil
}

// GetMonthlyActionCount returns the number of audit events for a customer in the current calendar month.
// Used for plan-tier action limit enforcement.
func (s *PgAuditStore) GetMonthlyActionCount(customerID string) (int, error) {
	var count int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM audit_events
		 WHERE customer_id = $1
		   AND event = $2
		   AND created_at >= DATE_TRUNC('month', NOW())`,
		customerID, string(EventActionExecuted),
	).Scan(&count)
	return count, err
}
