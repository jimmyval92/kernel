package intent

import "testing"

func TestEvaluateDrift(t *testing.T) {
	tests := []struct {
		name     string
		intent   string
		action   string
		target   string
		wantOK   bool
		wantMsg  string
	}{
		{
			name:   "financial action matches financial intent",
			intent: "financial", action: "initiate_refund", target: "stripe",
			wantOK: true,
		},
		{
			name:   "data_access action matches data_access intent",
			intent: "data_access", action: "execute_query", target: "postgres",
			wantOK: true,
		},
		{
			name:   "communication action matches",
			intent: "communication", action: "send_email", target: "sendgrid",
			wantOK: true,
		},
		{
			name:    "financial action drifts from data_access intent",
			intent:  "data_access", action: "initiate_refund", target: "stripe",
			wantOK:  false,
			wantMsg: "action_drift",
		},
		{
			name:    "wrong target drifts",
			intent:  "financial", action: "initiate_refund", target: "postgres",
			wantOK:  false,
			wantMsg: "target_drift",
		},
		{
			name:    "unrecognised intent category",
			intent:  "unknown_category", action: "anything", target: "",
			wantOK:  false,
			wantMsg: "unrecognised_intent_category",
		},
		{
			name:   "empty target is allowed",
			intent: "financial", action: "get_balance", target: "",
			wantOK: true,
		},
		{
			name:   "case insensitive target",
			intent: "financial", action: "initiate_refund", target: "Stripe",
			wantOK: true,
		},
		{
			name:   "infrastructure action matches",
			intent: "infrastructure", action: "restart_service", target: "aws",
			wantOK: true,
		},
		{
			name:   "code action matches",
			intent: "code", action: "create_pr", target: "github",
			wantOK: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, msg := EvaluateDrift(tt.intent, tt.action, tt.target)
			if ok != tt.wantOK {
				t.Errorf("EvaluateDrift(%q, %q, %q) = %v, want %v", tt.intent, tt.action, tt.target, ok, tt.wantOK)
			}
			if !ok && tt.wantMsg != "" {
				if len(msg) == 0 {
					t.Errorf("expected message containing %q, got empty", tt.wantMsg)
				} else if !contains(msg, tt.wantMsg) {
					t.Errorf("message %q does not contain %q", msg, tt.wantMsg)
				}
			}
		})
	}
}

func TestTaxonomy_AllCategoriesHaveActions(t *testing.T) {
	for name, cat := range Taxonomy {
		if len(cat.AllowedActions) == 0 {
			t.Errorf("category %q has no allowed actions", name)
		}
		if cat.RiskLevel == "" {
			t.Errorf("category %q has no risk level", name)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
