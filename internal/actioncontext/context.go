// Package actioncontext builds a structured, audit-safe snapshot of the
// business-meaningful fields of an agent action (ADR-0004, per-action context
// schema). It turns the opaque action params blob into a small, named set of
// fields the dashboard and compliance export can render — "wire $5,000 to
// Demo Vendor (IBAN GB29••••6819)" instead of a raw JSON dump.
//
// Two safety rules, enforced here so callers can't forget:
//   - Sensitive fields (IBAN, account numbers, recipient emails) are REDACTED
//     via governance.Redact — the raw value is never stored.
//   - Long free-text fields (SQL, email bodies) are TRUNCATED so a single
//     action can't bloat the audit row.
//
// The package is pure: no DB, no network, no hot-path state. BuildContext is a
// deterministic function of (action, params). Unknown actions, or known
// actions with none of their fields present, yield nil (→ NULL context column;
// mirrors the rationale nil-when-absent pattern).
package actioncontext

import (
	"fmt"

	"github.com/onkernel/kernel/internal/governance"
)

// Context is the per-action structured snapshot persisted to
// audit_events.context (JSONB) and rendered in the Log Inspector. It is a
// DERIVED field — deliberately excluded from the audit hash chain (see
// chain.go's canonical allowlist), exactly like rationale.
type Context struct {
	Action string                 `json:"action"`
	Fields map[string]interface{} `json:"fields"`
}

// Field describes one capturable parameter for an action.
type Field struct {
	Param     string // key in the action's params map
	Label     string // human label; also the redaction "matcher name"
	Sensitive bool   // if true, value is redacted via governance.Redact (never stored raw)
	MaxLen    int    // if >0, string values are truncated to this many runes
}

// Registry maps an action to the fields worth capturing for it. Field choices
// follow ADR-0004; extend here (not at call sites) when adding actions. Keep
// Sensitive accurate — it is the only thing standing between a raw IBAN/PAN and
// the audit log.
var Registry = map[string][]Field{
	"wire_transfer": {
		{Param: "amount", Label: "Amount"},
		{Param: "currency", Label: "Currency"},
		{Param: "beneficiary_name", Label: "Beneficiary"},
		{Param: "beneficiary_iban", Label: "IBAN", Sensitive: true},
		{Param: "reference", Label: "Reference", MaxLen: 140},
	},
	"initiate_transfer": {
		{Param: "amount", Label: "Amount"},
		{Param: "currency", Label: "Currency"},
		{Param: "destination_account", Label: "Destination Account", Sensitive: true},
		{Param: "recipient", Label: "Recipient"},
	},
	"execute_query": {
		{Param: "database", Label: "Database"},
		{Param: "sql", Label: "SQL", MaxLen: 500},
		{Param: "row_limit", Label: "Row Limit"},
	},
	"send_email": {
		{Param: "to", Label: "Recipient", Sensitive: true},
		{Param: "subject", Label: "Subject", MaxLen: 200},
		{Param: "body", Label: "Body", MaxLen: 280},
	},
	"process_document": {
		{Param: "document_id", Label: "Document ID"},
		{Param: "document_type", Label: "Document Type"},
		{Param: "source_url", Label: "Source URL", MaxLen: 300},
		{Param: "page_count", Label: "Page Count"},
	},
}

// BuildContext extracts the registry's fields for `action` from `params`,
// redacting sensitive values and truncating long ones. Returns nil when the
// action is unregistered or none of its fields are present — so callers can
// attach the result directly and a nil simply means "no context to store".
func BuildContext(action string, params map[string]interface{}) *Context {
	fields, ok := Registry[action]
	if !ok || params == nil {
		return nil
	}

	out := make(map[string]interface{})
	for _, f := range fields {
		raw, present := params[f.Param]
		if !present || raw == nil {
			continue
		}
		switch {
		case f.Sensitive:
			// Never store the raw value — redact (mask middle) + label it.
			out[f.Param] = governance.Redact(toString(raw), f.Label, "params."+f.Param)
		case f.MaxLen > 0:
			if s, isStr := raw.(string); isStr {
				out[f.Param] = truncate(s, f.MaxLen)
			} else {
				out[f.Param] = raw
			}
		default:
			out[f.Param] = raw
		}
	}

	if len(out) == 0 {
		return nil
	}
	return &Context{Action: action, Fields: out}
}

// toString renders a param value as a string for redaction. Strings pass
// through; everything else uses %v (amounts, ids, etc. rarely reach here since
// sensitive fields are string-typed, but be defensive).
func toString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// truncate shortens s to at most max runes, appending a marker when it cuts.
// Rune-aware so it never splits a multibyte character.
func truncate(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "… (truncated)"
}
