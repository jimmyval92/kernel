package proxy

import (
	"testing"

	"github.com/onkernel/kernel/internal/audit"
	"github.com/onkernel/kernel/internal/token"
)

// scopeFor builds an approved-decision scope with the approved fingerprint
// computed the same way the ALLOW path does.
func scopeFor(action string, params map[string]any) token.Scope {
	fp, inputs, _ := audit.FingerprintMaterialParams(params)
	return token.Scope{
		Action:              action,
		Params:              params,
		ApprovedFingerprint: fp[:],
		FingerprintInputs:   inputs,
		DecisionID:          "decision-1",
	}
}

func TestClassifyDivergence_AllTypes(t *testing.T) {
	approved := map[string]any{"amount": 1000.0, "currency": "GBP", "counterparty": "bank-A"}
	sc := scopeFor("issue_refund", approved)

	cases := []struct {
		name           string
		executedParams map[string]any
		executedAction string
		scope          token.Scope
		want           string
	}{
		{
			name:           "match — executed equals approved",
			executedParams: map[string]any{"amount": 1000.0, "currency": "GBP", "counterparty": "bank-A"},
			executedAction: "issue_refund",
			scope:          sc,
			want:           "match",
		},
		{
			name:           "param_drift — amount mutated",
			executedParams: map[string]any{"amount": 1500.0, "currency": "GBP", "counterparty": "bank-A"},
			executedAction: "issue_refund",
			scope:          sc,
			want:           "param_drift",
		},
		{
			name:           "target_drift — counterparty mutated",
			executedParams: map[string]any{"amount": 1000.0, "currency": "GBP", "counterparty": "bank-B"},
			executedAction: "issue_refund",
			scope:          sc,
			want:           "target_drift",
		},
		{
			name:           "action_substitution — different action executed",
			executedParams: approved,
			executedAction: "bulk_export",
			scope:          sc,
			want:           "action_substitution",
		},
		{
			name:           "unmatched_execution — no approved fingerprint to verify against",
			executedParams: approved,
			executedAction: "issue_refund",
			scope:          token.Scope{Action: "issue_refund", Params: approved}, // no ApprovedFingerprint
			want:           "unmatched_execution",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fp, _, _ := audit.FingerprintMaterialParams(c.executedParams)
			got, summary := classifyDivergence(c.scope, c.executedParams, c.executedAction, fp, false)
			if got != c.want {
				t.Fatalf("classifyDivergence = %q, want %q (summary: %q)", got, c.want, summary)
			}
			if c.want != "match" && summary == "" {
				t.Errorf("expected a non-empty divergence summary for %s", c.want)
			}
		})
	}
}

// A fingerprint error (un-fingerprintable execution) classifies as
// unmatched_execution, never silently as match.
func TestClassifyDivergence_FingerprintErrorIsUnmatched(t *testing.T) {
	sc := scopeFor("issue_refund", map[string]any{"amount": 1000.0})
	got, _ := classifyDivergence(sc, map[string]any{"amount": 1000.0}, "issue_refund", [32]byte{}, true)
	if got != "unmatched_execution" {
		t.Fatalf("fpErr classified as %q, want unmatched_execution", got)
	}
}
