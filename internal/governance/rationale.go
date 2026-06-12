package governance

// Rationale is the structured Decision Rationale persisted on each audit event
// (audit_events.rationale JSONB) and rendered in the Log Inspector. Per
// ADR-0002 it replaces the free-text "Decision Rationale" string with a
// data-driven object so that:
//
//   - the dashboard renders a precise human sentence (which control, which
//     field, what to do about it) instead of one generic scary string;
//   - compliance export reads structured fields rather than parsing strings;
//   - the audit log is filterable by control_id ("all GOV-D-02 denials").
//
// MatchedHint is ALWAYS redacted — never store the raw secret/PII. Use
// Redact() to produce it.
type Rationale struct {
	ControlID    string `json:"control_id"`              // "GOV-D-02" ("" for clean ALLOW)
	ControlName  string `json:"control_name"`            // "Secret Shield"
	Layer        string `json:"layer"`                   // "scanner" | "intent" | "policy" | "control" | ""
	Verdict      string `json:"verdict"`                 // "BLOCKED"|"DENY"|"REQUIRE_HUMAN"|"ALLOW"
	MatchedField string `json:"matched_field,omitempty"` // "params.body"
	MatchedHint  string `json:"matched_hint,omitempty"`  // REDACTED preview, never raw
	Summary      string `json:"summary"`                 // human one-liner for the UI
	Remediation  string `json:"remediation,omitempty"`   // what the operator should do
	OWASP        string `json:"owasp,omitempty"`         // "LLM06"
	EUAIAct      string `json:"eu_ai_act,omitempty"`     // "Art. 15"
}

// fromControl seeds a Rationale with a control's static metadata. Callers then
// fill in the per-event fields (Verdict, MatchedField, MatchedHint, and
// optionally override Summary/Remediation with event-specific phrasing).
func fromControl(c Control, verdict string) Rationale {
	return Rationale{
		ControlID:   c.ID,
		ControlName: c.Name,
		Layer:       string(c.Layer),
		Verdict:     verdict,
		Summary:     c.Summary,
		Remediation: c.Remediation,
		OWASP:       c.OWASP,
		EUAIAct:     c.EUAIAct,
	}
}

// ScannerBlock builds the rationale for a Layer-1 scanner block. matcherName +
// field come from the scanner Violation (Type, Path); rawValue is the matched
// substring, which is redacted into MatchedHint and never stored raw.
func ScannerBlock(matcherName, field, rawValue string) Rationale {
	c, ok := ControlForScanner(matcherName)
	if !ok {
		// Unmapped matcher — degrade gracefully to a generic scanner control
		// rather than dropping the rationale. Flag for follow-up by leaving
		// ControlID as the matcher name so it's greppable.
		return Rationale{
			ControlID:    "GOV-S-00",
			ControlName:  "Guardrail Scanner",
			Layer:        string(LayerScanner),
			Verdict:      "BLOCKED",
			MatchedField: field,
			MatchedHint:  Redact(rawValue, matcherName, field),
			Summary:      "A guardrail scanner flagged this payload (" + matcherName + ").",
			Remediation:  "Review the flagged value. If legitimate, configure the scanner to allow this pattern.",
		}
	}
	r := fromControl(c, "BLOCKED")
	r.MatchedField = field
	r.MatchedHint = Redact(rawValue, matcherName, field)
	return r
}

// IntentDrift builds the rationale for a Layer-2 intent boundary block.
func IntentDrift(intent, action, target, driftMsg string) Rationale {
	c, _ := Get("GOV-I-01")
	r := fromControl(c, "BLOCKED")
	r.MatchedField = "action"
	r.MatchedHint = action
	if target != "" {
		r.MatchedHint = action + " → " + target
	}
	r.Summary = "Action '" + action + "' falls outside the session's declared intent '" + intent + "'."
	if driftMsg != "" {
		r.Summary += " (" + driftMsg + ")"
	}
	return r
}

// PolicyDeny builds the rationale for a Layer-3 policy DENY produced by an
// explicit rule (amount threshold, action allowlist, etc.).
func PolicyDeny(action, detail string) Rationale {
	c, _ := Get("GOV-P-01")
	r := fromControl(c, "DENY")
	r.MatchedField = "action"
	r.MatchedHint = action
	if detail != "" {
		r.Summary = detail
	}
	return r
}

// PolicyRequireHuman builds the rationale for a REQUIRE_HUMAN escalation.
func PolicyRequireHuman(action, detail string) Rationale {
	c, _ := Get("GOV-P-01")
	r := fromControl(c, "REQUIRE_HUMAN")
	r.MatchedField = "action"
	r.MatchedHint = action
	if detail != "" {
		r.Summary = detail
	}
	return r
}

// DefaultDeny builds the rationale for the zero-trust default_deny — an action
// the agent never declared in its policy. This is a SELLING POINT (Hugo
// feedback Critical #2): Kernel blocks undeclared actions, unlike binary
// allowlist tools. The message says so proudly and tells the operator how to
// allow it if intended.
func DefaultDeny(action string) Rationale {
	c, _ := Get("GOV-P-02")
	r := fromControl(c, "DENY")
	r.MatchedField = "action"
	r.MatchedHint = action
	r.Summary = "Action '" + action + "' is not in the agent's declared policy allowlist. Kernel denies undeclared actions by default (zero-trust / least privilege)."
	return r
}

// ControlGroupBlock builds the rationale for a Layer-2 control-group breach
// (rate limit, spend cap, circuit breaker).
func ControlGroupBlock(action, detail string) Rationale {
	c, _ := Get("GOV-C-01")
	r := fromControl(c, "BLOCKED")
	r.MatchedField = "action"
	r.MatchedHint = action
	if detail != "" {
		r.Summary = detail
	}
	return r
}

// Allowed builds the positive rationale for an executed action — no control
// fired; every layer cleared.
func Allowed() Rationale {
	return Rationale{
		Verdict: "ALLOW",
		Summary: "All governance layers (authentication, guardrails, control group, policy) cleared. The action was authorised and executed.",
	}
}

// ExecutionVerification builds the rationale for a GOV-V-01 reconciliation row
// (event=execution_reconciled, Sprint 04). `result` is one of the six divergence
// types (match / param_drift / target_drift / action_substitution /
// unmatched_execution / approved_not_executed); `summary` is the human-readable
// divergence description (e.g. "approved amount 1000, executed amount 1500").
//
// Verdict is MATCH or DIVERGENCE — descriptive for the Log Inspector. These are
// NOT gate verdicts (the action already executed; reconciliation records, it
// does not block), and reconciliation rows are keyed by event, never counted in
// the ALLOW/DENY KPIs. The canonical result + both fingerprint hexes + quality +
// source are stored in the audit row's result_json by the reconciler.
func ExecutionVerification(result, summary string) Rationale {
	c, _ := Get("GOV-V-01")
	verdict := "MATCH"
	if result != "match" {
		verdict = "DIVERGENCE"
	}
	r := fromControl(c, verdict)
	r.MatchedField = "executed_params"
	if summary != "" {
		r.Summary = summary
	}
	return r
}
