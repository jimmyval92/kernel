package audit

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/onkernel/kernel/internal/actioncontext"
	"github.com/onkernel/kernel/internal/governance"
	"github.com/onkernel/kernel/internal/owasp"
)

// GlobalStore is the PostgreSQL audit store, set at startup. Must be non-nil before any Log() call.
var GlobalStore *PgAuditStore

type Event string

const (
	EventTokenIssued    Event = "token_issued"
	EventTokenDenied    Event = "token_denied"
	EventActionExecuted Event = "action_executed"
	EventPolicyDenial   Event = "policy_denial"
	EventBlocked        Event = "blocked"
	EventCircuitTrip    Event = "circuit_trip"
	EventEscalated      Event = "escalated"
	EventApproved       Event = "approved"
	EventRejected       Event = "rejected"
	// GOV-V-01 execution verification (Sprint 04). EventExecutionReconciled is
	// the signed reconciliation row appended at the customer_targets egress;
	// EventCircuitTrippedByDivergence fires when an agent's divergence rate
	// crosses the GOV-C-01 threshold (see #8).
	EventExecutionReconciled        Event = "execution_reconciled"
	EventCircuitTrippedByDivergence Event = "circuit_breaker_tripped_by_divergence"
	// EventCrossTenantRejected fires when a request references a decision_id
	// that doesn't belong to the authenticated customer (execution-verification
	// §3). Shared cross-tenant boundary reused by A2A when it revives — hence
	// the value the spec pins for grep/test stability.
	EventCrossTenantRejected Event = "a2a_cross_tenant_rejected"
	// A2A delegation rejections (W4.2). Both recorded internally for our audit
	// visibility; the caller-facing response is identical for not-found and
	// cross-tenant (no existence fingerprinting — lessons.md #53).
	EventA2AParentNotFound Event = "a2a_parent_not_found"
	EventA2ADepthExceeded  Event = "a2a_depth_exceeded"
	// A2A agent lifecycle (Hugo ask). EventA2AScopeViolation fires when an
	// orchestrator delegates an action a child's own policy denies (the child is
	// auto-flagged). EventAgentBlocked fires when an authorization-blocked agent
	// is refused at the proxy gate.
	EventA2AScopeViolation Event = "a2a_scope_violation"
	EventAgentBlocked      Event = "agent_blocked"
	EventAnomaly           Event = "anomaly_detected"
	EventIntentDrift       Event = "intent_drift"
	EventPIIDetected       Event = "pii_detected"
	EventSecretBlocked     Event = "secret_blocked"
	EventSecurityBlocked   Event = "security_blocked"
	EventControlBlocked    Event = "control_blocked"

	// Encryption Events
	EventKeyRegistered Event = "key_registered"
	EventDataEncrypted Event = "data_fetched_encrypted"

	// Configuration Events (Audit of the Auditor)
	EventAgentCreated    Event = "agent_registered"
	EventPolicyCreated   Event = "policy_created"
	EventPolicyAttached  Event = "policy_attached"
	EventGuardrailUpdate Event = "guardrail_updated"
	EventControlUpdate   Event = "control_group_updated"

	// Plan / Billing Events — emitted by PR2 enforcement code per pricing
	// spec §2.3. Constants ship now so PR2 doesn't have to touch the audit
	// module to add them; nothing currently emits them.
	EventPlanLimitExceeded Event = "plan_limit_exceeded"
	EventPlanCeilingHit    Event = "plan_ceiling_hit"
	EventPlanSoftWarning   Event = "plan_soft_warning"
	EventFeatureNotInTier  Event = "feature_not_in_tier"
	EventAuditPruned       Event = "audit_pruned"

	// Auth events — Sprint 03 §2 final wire (login success). Emitted by
	// HandleLogin after TOTP verify; the new-device-login email + the
	// trusted_devices UPSERT are derived from this audit row. Also carries
	// customer_id so it lands in the customer-scoped audit projection the
	// Sprint 03 §6 SIEM stream serves; no agent_id because the actor is a
	// human user.
	EventUserLogin Event = "user_login"

	// Slack approval events (W1.9). Emitted by the dispatch goroutine + the
	// /v1/slack/interactions callback. Reuse EventApproved/EventRejected
	// when a Slack user is the approver — distinguish via the
	// `decision_source='slack_approval'` field on the audit row (PSE locked
	// Audit-2 to option b). The Requested/DispatchFailed events are
	// telemetry: how often we sent a Block Kit message vs how often Slack
	// rejected it (5s timeout / 5xx / 429 retry exhausted).
	EventSlackApprovalRequested Event = "slack_approval_requested"
	EventSlackDispatchFailed    Event = "slack_dispatch_failed"
	EventSlackCallbackInvalid   Event = "slack_callback_invalid"
)

type AuditEntry struct {
	ID         string `json:"id"`
	CustomerID string `json:"customer_id,omitempty"`
	// WorkspaceID is the sandbox-or-prod workspace the event belongs to.
	// Nullable in the DB until PR3 NOT NULL flip; system events that
	// pre-date workspaces or aren't scoped to one leave it empty.
	WorkspaceID string `json:"workspace_id,omitempty"`
	// RegulatoryAnchor (W1.11) — canonical regulatory anchors this event is
	// mapped to. Inherited from the policy's RegulatoryRefs at verdict time
	// (every verdict type — ALLOW, DENY, REQUIRE_HUMAN, BLOCKED — propagates
	// the anchors). Stored as TEXT[] in `audit_events.regulatory_anchor`
	// with a GIN index for the OR-semantics filter on `GET /api/audit`.
	RegulatoryAnchor []string                 `json:"regulatory_anchor,omitempty"`
	ChainID          string                   `json:"chain_id,omitempty"`
	Timestamp        string                   `json:"timestamp"`
	Event            Event                    `json:"event"`
	AgentID          string                   `json:"agent_id,omitempty"`
	Action           string                   `json:"action,omitempty"`
	Amount           float64                  `json:"amount,omitempty"`
	Currency         string                   `json:"currency,omitempty"`
	Result           interface{}              `json:"result,omitempty"`
	ReasoningTrace   string                   `json:"reasoning_trace,omitempty"`
	Alternatives     []map[string]interface{} `json:"alternatives,omitempty"`
	DurationMs       int64                    `json:"duration_ms,omitempty"`
	Tags             []string                 `json:"tags,omitempty"`
	References       []owasp.Reference        `json:"references,omitempty"`
	DecisionSource   string                   `json:"decision_source,omitempty"`
	Approver         string                   `json:"approver,omitempty"`
	// ParentAuditID (Sprint 04, GOV-V-01) — links a child row to a parent
	// decision. Set on execution_reconciled rows (→ the originating decision)
	// and, when A2A revives, on delegation rows. Empty for ordinary rows.
	// CHAINED field: included in CanonicalEntryJSON with omitempty, so the
	// parent linkage is tamper-evident (relinking a signed reconciliation row
	// onto a different decision breaks the chain hash). omitempty keeps every
	// pre-v1 row's canonical form byte-identical — existing chains verify
	// unchanged. Persisted in audit_events.parent_audit_id (FK → audit_events.id).
	ParentAuditID string `json:"parent_audit_id,omitempty"`
	// ParentAgentID + DelegationDepth (Sprint 04, W4.2 A2A delegation chain).
	// Set on a delegated (child) action: ParentAgentID is the delegator's agent,
	// DelegationDepth is parent.DelegationDepth+1 (0 for a root action). Persisted
	// in audit_events.parent_agent_id / delegation_depth (migration 000041).
	// DERIVED/linkage fields — NOT in the chain canonical form (the parent linkage
	// that IS tamper-evident is parent_audit_id, already in CanonicalEntryJSON).
	ParentAgentID   string `json:"parent_agent_id,omitempty"`
	DelegationDepth int    `json:"delegation_depth,omitempty"`
	// Rationale (ADR-0002) — structured Decision Rationale persisted into the
	// audit_events.rationale JSONB column and rendered in the Log Inspector.
	// Nil for events that carry no rationale (clean ALLOW, system events) and
	// for legacy rows. DERIVED field: deliberately excluded from the hash
	// chain's canonical form (see chain.go CanonicalEntryJSON).
	Rationale *governance.Rationale `json:"rationale,omitempty"`
	// Context (ADR-0004) — structured per-action snapshot (amounts,
	// beneficiaries, redacted IBANs, truncated SQL) persisted into the
	// audit_events.context JSONB column. Nil for unregistered actions, system
	// events, and legacy rows. DERIVED field: like Rationale, excluded from the
	// hash chain's canonical form (chain.go CanonicalEntryJSON).
	Context *actioncontext.Context `json:"context,omitempty"`
	// ApprovedFingerprint + FingerprintInputs (Sprint 04, GOV-V-01) — set on the
	// ALLOW decision row. ApprovedFingerprint is the SHA-256 over the approved
	// material params (BYTEA); FingerprintInputs is the canonical material JSON
	// it was taken over (JSONB). The egress reconciler compares the executed
	// fingerprint against ApprovedFingerprint. Empty for non-decision rows and
	// for decisions outside the execution-verification feature. DERIVED fields:
	// excluded from the chain canonical form — the underlying material params
	// (amount/currency) are already chained, and the reconciliation row that
	// carries both fingerprint hexes is itself chain-signed.
	ApprovedFingerprint []byte `json:"approved_fingerprint,omitempty"`
	FingerprintInputs   []byte `json:"fingerprint_inputs,omitempty"`
}

type AuditStore interface {
	Save(entry AuditEntry) error
	List(customerID string) ([]AuditEntry, error)
	GetByID(id string) (AuditEntry, bool)
}

func Log(entry AuditEntry) {
	LogReturningID(entry)
}

// LogReturningID is Log() that returns the audit-event id of the row it wrote.
// Used where a caller needs the id afterwards — e.g. the ALLOW decision row's
// id is returned to the customer as decision_id and stamped on the issued token
// so the egress reconciler can link the execution_reconciled row back to it.
// A pre-set entry.ID is preserved (not overwritten), so a caller may choose the
// id in advance; empty → a fresh uuid.
func LogReturningID(entry AuditEntry) string {
	if entry.ID == "" {
		entry.ID = uuid.New().String()
	}
	entry.Timestamp = time.Now().Format(time.RFC3339)
	slog.Info("audit.event", "event", entry.Event, "source", entry.DecisionSource, "approver", entry.Approver, "agent_id", entry.AgentID)

	// Auto-populate enforcement references for denial/block/escalation events
	if len(entry.References) == 0 {
		resultStr := fmt.Sprintf("%v", entry.Result)
		entry.References = owasp.GetEnforcementReferences(string(entry.Event), entry.Action, resultStr)
	}

	if entry.DecisionSource == "" {
		entry.DecisionSource = "kernel"
	}

	if GlobalStore != nil {
		if err := GlobalStore.LogEvent(entry); err != nil {
			slog.Error("audit.log_failed", "error", err, "event", entry.Event)
		}
	} else {
		slog.Warn("audit.event_dropped", "event", entry.Event, "agent_id", entry.AgentID, "reason", "no store")
	}

	GlobalStreamer.Broadcast(entry)
	return entry.ID
}

func GetByID(id string) (AuditEntry, bool) {
	if GlobalStore != nil {
		return GlobalStore.GetByID(id)
	}
	return AuditEntry{}, false
}

func ToggleTag(id, tag string) {
	if GlobalStore != nil {
		GlobalStore.ToggleTag(id, tag)
	}
}
