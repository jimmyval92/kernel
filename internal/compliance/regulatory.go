package compliance

import (
	"strings"
	"time"

	"github.com/onkernel/kernel/internal/audit"
)

// Regulatory export formats (Hugo GTM ask, 2026-06-15). Each takes the
// customer's audit trail and presents it through one regulatory framework's
// lens: it keeps the events that framework cares about, relabels the columns in
// that framework's language, and stamps a citation header.
//
// IMPORTANT framing: none of GDPR / DORA / the EU AI Act mandate a file schema
// for audit logs — they specify what must be *evidenced* (records of
// processing, ICT-incident logs, automatic AI record-keeping). These exports
// are "aligned with" that guidance, NOT a certification. The Disclaimer says so
// and ships in every report.
const (
	FormatGDPR    = "gdpr"
	FormatEUAIAct = "eu_ai_act"
	FormatDORA    = "dora"
)

// IsRegulatoryFormat reports whether `format` is one of the regulatory lenses.
func IsRegulatoryFormat(format string) bool {
	switch format {
	case FormatGDPR, FormatEUAIAct, FormatDORA:
		return true
	}
	return false
}

// RegulatoryReport is the trail-wide, framework-shaped export. Events are
// ordered column→value maps (Columns gives the canonical order) so the JSON and
// CSV renderers stay in lockstep with framework-specific column sets.
type RegulatoryReport struct {
	Framework     string              `json:"framework"`
	FrameworkName string              `json:"framework_name"`
	Citations     []string            `json:"citations"`
	Disclaimer    string              `json:"disclaimer"`
	CustomerID    string              `json:"customer_id"`
	GeneratedAt   string              `json:"generated_at"`
	From          string              `json:"from"`
	To            string              `json:"to"`
	Attestation   *Attestation        `json:"attestation,omitempty"`
	Columns       []string            `json:"columns"`
	EventCount    int                 `json:"event_count"`
	Events        []map[string]string `json:"events"`
}

// frameworkSpec describes one regulatory lens.
type frameworkSpec struct {
	Name       string
	Citations  []string
	Disclaimer string
	Columns    []string
	relevant   func(audit.AuditEntry) bool
	row        func(audit.AuditEntry) map[string]string
}

var frameworkSpecs = map[string]frameworkSpec{
	FormatEUAIAct: {
		Name:       "EU Artificial Intelligence Act",
		Citations:  []string{"EU AI Act Art. 12 (record-keeping)", "EU AI Act Art. 14 (human oversight)"},
		Disclaimer: "Aligned with EU AI Act Art. 12 record-keeping + Art. 14 human-oversight guidance. Not a conformity assessment or certification.",
		// Art. 12 wants the full traceable operation log of the AI system.
		relevant: anyOf(in(decisionEvents), anchored("eu-ai-act")),
		Columns:  []string{"timestamp", "agent_id", "action", "verdict", "human_oversight", "input_class", "rationale", "regulatory_anchor"},
		row: func(e audit.AuditEntry) map[string]string {
			return map[string]string{
				"timestamp":         e.Timestamp,
				"agent_id":          e.AgentID,
				"action":            e.Action,
				"verdict":           verdictOf(e),
				"human_oversight":   humanOversight(e),
				"input_class":       inputClass(e),
				"rationale":         rationaleSummary(e),
				"regulatory_anchor": strings.Join(e.RegulatoryAnchor, "; "),
			}
		},
	},
	FormatGDPR: {
		Name:       "General Data Protection Regulation",
		Citations:  []string{"GDPR Art. 30 (records of processing)", "GDPR Art. 22 (automated decision-making)", "GDPR Art. 32 (security of processing)"},
		Disclaimer: "Aligned with GDPR Art. 30 records-of-processing, Art. 22 automated-decision, and Art. 32 security guidance. Not a Record of Processing Activities by itself, nor legal advice.",
		// Art. 22 (automated decisions + safeguards) + Art. 32 (PII/security).
		relevant: anyOf(in(gdprEvents), anchored("gdpr")),
		Columns:  []string{"timestamp", "processing_agent", "operation", "automated_decision", "human_safeguard", "data_protection_event", "rationale", "regulatory_anchor"},
		row: func(e audit.AuditEntry) map[string]string {
			return map[string]string{
				"timestamp":             e.Timestamp,
				"processing_agent":      e.AgentID,
				"operation":             e.Action,
				"automated_decision":    verdictOf(e),
				"human_safeguard":       humanOversight(e),
				"data_protection_event": dataProtectionEvent(e),
				"rationale":             rationaleSummary(e),
				"regulatory_anchor":     strings.Join(e.RegulatoryAnchor, "; "),
			}
		},
	},
	FormatDORA: {
		Name:       "Digital Operational Resilience Act",
		Citations:  []string{"DORA Art. 11 (ICT risk management)", "DORA Art. 17 (ICT-related incident management)"},
		Disclaimer: "Aligned with DORA Art. 11 ICT-risk-management and Art. 17 incident-logging guidance. Not a regulatory incident report submission.",
		// Art. 17: identify, track, log, categorise + classify ICT incidents.
		relevant: anyOf(in(doraEvents), anchored("dora")),
		Columns:  []string{"timestamp", "ict_asset", "incident_type", "severity", "classification", "root_cause", "regulatory_anchor"},
		row: func(e audit.AuditEntry) map[string]string {
			return map[string]string{
				"timestamp":         e.Timestamp,
				"ict_asset":         e.AgentID,
				"incident_type":     string(e.Event),
				"severity":          doraSeverity(e),
				"classification":    verdictOf(e),
				"root_cause":        rationaleSummary(e),
				"regulatory_anchor": strings.Join(e.RegulatoryAnchor, "; "),
			}
		},
	},
}

// RenderRegulatoryReport builds the framework-shaped report from the customer's
// trail entries (chronological). `from`/`to` bound the window the handler
// queried. Unknown formats return an empty report with ok=false.
func RenderRegulatoryReport(customerID, format string, from, to, generatedAt time.Time, entries []audit.AuditEntry) (RegulatoryReport, bool) {
	spec, ok := frameworkSpecs[format]
	if !ok {
		return RegulatoryReport{}, false
	}
	events := make([]map[string]string, 0, len(entries))
	for _, e := range entries {
		if spec.relevant(e) {
			events = append(events, spec.row(e))
		}
	}
	return RegulatoryReport{
		Framework:     format,
		FrameworkName: spec.Name,
		Citations:     spec.Citations,
		Disclaimer:    spec.Disclaimer,
		CustomerID:    customerID,
		GeneratedAt:   generatedAt.UTC().Format(time.RFC3339),
		From:          from.UTC().Format(time.RFC3339),
		To:            to.UTC().Format(time.RFC3339),
		Columns:       spec.Columns,
		EventCount:    len(events),
		Events:        events,
	}, true
}

// --- relevance predicates ---------------------------------------------------

// decisionEvents is the full set of decision/governance-bearing events — the
// EU AI Act wants the whole operational trail, not just exceptions.
var decisionEvents = map[string]bool{
	"token_issued": true, "token_denied": true, "policy_denial": true,
	"escalated": true, "approved": true, "rejected": true, "blocked": true,
	"secret_blocked": true, "pii_detected": true, "intent_drift": true,
	"anomaly_detected": true, "circuit_trip": true, "action_executed": true,
	"execution_reconciled": true, "security_blocked": true, "control_blocked": true,
}

// gdprEvents: automated decisions (Art. 22) + data-protection events (Art. 32).
var gdprEvents = map[string]bool{
	"token_issued": true, "token_denied": true, "policy_denial": true,
	"escalated": true, "approved": true, "rejected": true,
	"pii_detected": true, "secret_blocked": true,
}

// doraEvents: operational-resilience incidents (Art. 17).
var doraEvents = map[string]bool{
	"policy_denial": true, "blocked": true, "circuit_trip": true,
	"circuit_breaker_tripped_by_divergence": true, "anomaly_detected": true,
	"secret_blocked": true, "security_blocked": true, "control_blocked": true,
	"intent_drift": true, "escalated": true,
}

func in(set map[string]bool) func(audit.AuditEntry) bool {
	return func(e audit.AuditEntry) bool { return set[string(e.Event)] }
}

func anchored(prefix string) func(audit.AuditEntry) bool {
	return func(e audit.AuditEntry) bool {
		for _, a := range e.RegulatoryAnchor {
			if strings.HasPrefix(a, prefix) {
				return true
			}
		}
		return false
	}
}

func anyOf(preds ...func(audit.AuditEntry) bool) func(audit.AuditEntry) bool {
	return func(e audit.AuditEntry) bool {
		for _, p := range preds {
			if p(e) {
				return true
			}
		}
		return false
	}
}

// --- column derivations -----------------------------------------------------

// verdictOf maps an event to its governance verdict. Mirrors the dashboard's
// classification so the export and the UI agree.
func verdictOf(e audit.AuditEntry) string {
	if e.Rationale != nil && e.Rationale.Verdict != "" {
		return e.Rationale.Verdict
	}
	switch string(e.Event) {
	case "token_issued", "approved", "action_executed", "execution_reconciled":
		return "ALLOW"
	case "token_denied", "policy_denial", "rejected":
		return "DENY"
	case "escalated":
		return "REQUIRE_HUMAN"
	case "blocked", "secret_blocked", "pii_detected", "security_blocked",
		"control_blocked", "intent_drift", "anomaly_detected", "circuit_trip":
		return "BLOCKED"
	}
	return ""
}

// humanOversight names the human in the loop on a manual decision (the Art. 14
// oversight / Art. 22 safeguard evidence). Empty for automated-only rows.
func humanOversight(e audit.AuditEntry) string {
	if e.Approver != "" {
		return e.Approver
	}
	if e.DecisionSource == "manual" || strings.Contains(e.DecisionSource, "slack") {
		return e.DecisionSource
	}
	if string(e.Event) == "escalated" {
		return "pending human approval"
	}
	return ""
}

func inputClass(e audit.AuditEntry) string {
	if e.Action != "" {
		return e.Action
	}
	return string(e.Event)
}

func rationaleSummary(e audit.AuditEntry) string {
	if e.Rationale != nil && e.Rationale.Summary != "" {
		return e.Rationale.Summary
	}
	return resultText(e.Result)
}

func dataProtectionEvent(e audit.AuditEntry) string {
	switch string(e.Event) {
	case "pii_detected":
		return "PII detected at boundary"
	case "secret_blocked":
		return "credential-shaped data blocked"
	}
	return ""
}

func doraSeverity(e audit.AuditEntry) string {
	switch string(e.Event) {
	case "blocked", "circuit_trip", "circuit_breaker_tripped_by_divergence",
		"security_blocked", "secret_blocked":
		return "high"
	case "policy_denial", "control_blocked", "anomaly_detected":
		return "medium"
	default:
		return "low"
	}
}
