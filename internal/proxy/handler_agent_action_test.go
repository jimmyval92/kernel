package proxy

import "testing"

// TestActivationGateBlocksProd locks in the production activation gate:
// inactive customers are blocked on prod but never on sandbox, and activation
// opens prod. Workspace IDs follow the canonical `<customer_id>-<kind>` form
// built by customer.Store.WorkspaceID.
func TestActivationGateBlocksProd(t *testing.T) {
	const (
		prodWS    = "cust1-prod"
		sandboxWS = "cust1-sandbox"
	)

	cases := []struct {
		name      string
		active    bool
		workspace string
		want      bool
	}{
		{"active prod allowed", true, prodWS, false},
		{"inactive prod blocked", false, prodWS, true},
		{"inactive sandbox allowed", false, sandboxWS, false},
		{"active sandbox allowed", true, sandboxWS, false},
		// Fail-closed: an unknown/legacy workspace that isn't the sandbox is
		// treated as production for a not-yet-activated customer.
		{"inactive unknown workspace blocked", false, "cust1-legacy", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := activationGateBlocksProd(tc.active, tc.workspace, sandboxWS)
			if got != tc.want {
				t.Errorf("activationGateBlocksProd(active=%v, ws=%q) = %v, want %v",
					tc.active, tc.workspace, got, tc.want)
			}
		})
	}
}
