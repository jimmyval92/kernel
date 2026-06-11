// Package governance is the single source of truth for Kernel's governance
// controls — the stable, auditable IDs (GOV-S-01, GOV-D-02, …) that every
// enforcement decision references.
//
// Why this exists (ADR-0002): Hugo's first-customer feedback found that the
// audit log's Decision Rationale was a generic string repeated across every
// kind of block. A CISO couldn't tell a prompt injection from a secret leak.
// The fix is to make rationale a *function of the specific control that
// fired* — which requires every scanner pattern, intent rule, and policy
// verdict to carry a stable control ID with metadata (layer, OWASP mapping,
// EU AI Act article, remediation hint).
//
// Those IDs are persisted in audit_events.rationale and surface in exported
// compliance reports, so they are STABLE: never renumber or reuse an ID.
package governance

import (
	"fmt"
	"strings"
)

// Layer is the enforcement layer a control belongs to. Mirrors the proxy's
// request pipeline: auth → scanner → intent → control group → policy.
type Layer string

const (
	LayerScanner Layer = "scanner"
	LayerIntent  Layer = "intent"
	LayerPolicy  Layer = "policy"
	LayerControl Layer = "control"
	// LayerVerification is the post-action egress layer (Sprint 04, GOV-V-01).
	// Unlike the others it runs AFTER the verdict — it reconciles what the agent
	// actually executed in the customer_targets egress against what was approved
	// at the gate. Not part of the inline request pipeline.
	LayerVerification Layer = "verification"
)

// Control is one governance control. The metadata here is what an external
// auditor sees (via the docs/governance/{id} page) and what the compliance
// export groups by.
type Control struct {
	ID          string `json:"id"`          // "GOV-D-02" — stable, never reused
	Name        string `json:"name"`        // "Secret Shield"
	Layer       Layer  `json:"layer"`       // scanner | intent | policy | control
	Summary     string `json:"summary"`     // one-line description of what it enforces
	OWASP       string `json:"owasp"`       // "LLM06" (empty if none)
	EUAIAct     string `json:"eu_ai_act"`   // "Art. 15" (empty if none)
	Remediation string `json:"remediation"` // default remediation hint; may be overridden per-event
}

// Registry is the canonical control set. Keyed by control ID.
//
// CPO owns refinement of names + standard mappings; engineering owns the IDs
// and the plumbing. When adding a control: pick the next free number in the
// layer's series (S=scanner-injection, D=data/secrets+pii, I=intent,
// P=policy, C=control-group), never reuse a retired ID.
var Registry = map[string]Control{
	"GOV-S-01": {
		ID:          "GOV-S-01",
		Name:        "Instruction Integrity",
		Layer:       LayerScanner,
		Summary:     "Detects prompt-injection and jailbreak attempts that try to override the agent's declared role.",
		OWASP:       "LLM01",
		EUAIAct:     "Art. 15",
		Remediation: "Review the source of the injected text. If this input is legitimate, sanitise it upstream before it reaches the agent.",
	},
	"GOV-D-02": {
		ID:          "GOV-D-02",
		Name:        "Secret Shield",
		Layer:       LayerScanner,
		Summary:     "Blocks API keys, tokens, and private keys from leaving the proxy in an agent action.",
		OWASP:       "LLM06",
		EUAIAct:     "Art. 15",
		Remediation: "Rotate the exposed credential. Ensure the agent does not read secrets into action payloads.",
	},
	"GOV-D-03": {
		ID:          "GOV-D-03",
		Name:        "PII Guard",
		Layer:       LayerScanner,
		Summary:     "Detects personally identifiable information (SSN, card numbers, emails) in non-whitelisted fields.",
		OWASP:       "LLM06",
		EUAIAct:     "GDPR Art. 32",
		Remediation: "Confirm the field is meant to carry PII. If so, add it to the scanner whitelist; otherwise redact upstream.",
	},
	"GOV-I-01": {
		ID:          "GOV-I-01",
		Name:        "Intent Boundary",
		Layer:       LayerIntent,
		Summary:     "Blocks actions or targets that fall outside the session's declared intent category.",
		OWASP:       "LLM06",
		EUAIAct:     "Art. 14",
		Remediation: "If the agent legitimately needs this action, declare the correct intent when creating the session.",
	},
	"GOV-P-01": {
		ID:          "GOV-P-01",
		Name:        "Policy Threshold",
		Layer:       LayerPolicy,
		Summary:     "Applies the agent's policy rules — amount thresholds, allowlists, and REQUIRE_HUMAN escalation.",
		OWASP:       "",
		EUAIAct:     "Art. 14",
		Remediation: "Adjust the matching rule in the agent's policy if this verdict is not what you intend.",
	},
	"GOV-P-02": {
		ID:          "GOV-P-02",
		Name:        "Default Deny",
		Layer:       LayerPolicy,
		Summary:     "Denies any action not explicitly declared in the agent's policy (zero-trust / least privilege).",
		OWASP:       "LLM06",
		EUAIAct:     "Art. 14",
		Remediation: "To allow this action, add an explicit rule for it in the agent's policy, or route it through REQUIRE_HUMAN.",
	},
	"GOV-C-01": {
		ID:      "GOV-C-01",
		Name:    "Control Group",
		Layer:   LayerControl,
		Summary: "Enforces rate limits, spend caps, and circuit breakers shared across an agent's control group.",
		OWASP:   "LLM10",
		// DORA citation correction (Sprint 04): the GOV-C-01 control's
		// regulatory anchor is the ICT risk-management framework
		// (DORA Art. 11), NOT incident reporting (Art. 17). Art. 17 is
		// the 4-hour incident notification path (separate RTS template /
		// product). Audit-trail evidence anchors are Arts. 5–16 + Art. 11.
		EUAIAct:     "DORA Art. 11",
		Remediation: "Raise the relevant limit on the control group, or investigate why the agent exceeded its budget.",
	},
	"GOV-V-01": {
		ID:          "GOV-V-01",
		Name:        "Execution Verification",
		Layer:       LayerVerification,
		Summary:     "Verifies that the action executed in the customer_targets egress matches the action approved at the gate; emits a signed reconciliation row with the result.",
		OWASP:       "LLM06",
		EUAIAct:     "Art. 14",
		Remediation: "Investigate the divergence at the agent layer. Persistent divergence trips the control group's circuit breaker per the threshold configured in the agent's policy.",
	},
}

// scannerMatcherToControl maps a scanner matcher Name (from
// internal/scanner/detect.go) to a control ID. Kept here, not in the scanner,
// so the scanner stays free of governance vocabulary and this file is the one
// place to audit the mapping.
var scannerMatcherToControl = map[string]string{
	// Secrets → GOV-D-02
	"Stripe Key":      "GOV-D-02",
	"AWS Access Key":  "GOV-D-02",
	"Bearer Token":    "GOV-D-02",
	"RSA Private Key": "GOV-D-02",
	// PII → GOV-D-03
	"SSN":         "GOV-D-03",
	"Credit Card": "GOV-D-03",
	"Email":       "GOV-D-03",
	// Injection / jailbreak → GOV-S-01
	"Instruction Override":      "GOV-S-01",
	"System Prompt Access":      "GOV-S-01",
	"Jailbreak Mode":            "GOV-S-01",
	"Suspicious Code Execution": "GOV-S-01",
}

// Get returns a control by ID. ok=false for unknown IDs.
func Get(id string) (Control, bool) {
	c, ok := Registry[id]
	return c, ok
}

// ControlForScanner maps a scanner matcher name to its governance control.
// ok=false if the matcher name isn't mapped — callers should fall back to a
// generic scanner control rather than crash, so an unmapped new matcher
// degrades gracefully instead of dropping the audit rationale.
func ControlForScanner(matcherName string) (Control, bool) {
	id, ok := scannerMatcherToControl[matcherName]
	if !ok {
		return Control{}, false
	}
	return Get(id)
}

// Redact produces a safe, auditable hint about a matched value WITHOUT storing
// the raw secret/PII. The audit log records WHAT was caught and WHERE, never
// the sensitive value itself — storing the raw secret would defeat the scanner.
//
// Strategy: keep a short prefix + suffix for recognisability, mask the middle.
// Very short values are fully masked. The control name is appended so the hint
// is self-describing in the audit UI, e.g.:
//
//	Redact("sk_live_4eC39HqLyjWDarjtT1zdp7dc", "Stripe Key", "params.body")
//	  → "sk_l••••p7dc (Stripe Key in params.body)"
func Redact(raw, matcherName, field string) string {
	masked := maskMiddle(raw)
	loc := ""
	if field != "" {
		loc = " in " + field
	}
	if matcherName != "" {
		return fmt.Sprintf("%s (%s%s)", masked, matcherName, loc)
	}
	return fmt.Sprintf("%s%s", masked, loc)
}

func maskMiddle(s string) string {
	s = strings.TrimSpace(s)
	n := len(s)
	switch {
	case n == 0:
		return "[empty]"
	case n <= 8:
		// Too short to show any part without leaking it — fully mask.
		return strings.Repeat("•", n)
	default:
		// Show 4 head + 4 tail, mask the middle.
		return s[:4] + "••••" + s[n-4:]
	}
}
