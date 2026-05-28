package proxy

import (
	"testing"

	"github.com/onkernel/kernel/internal/customer"
)

// TestCustomerGate locks in the shared admin + activation authorization gate
// (#17) that every hot-path entrypoint now calls. The blocked check fires on
// EVERY workspace; the activation check fires only on non-sandbox workspaces
// for not-yet-activated customers; a nil customer fails closed.
func TestCustomerGate(t *testing.T) {
	const (
		prodWS    = "cust1-prod"
		sandboxWS = "cust1-sandbox"
	)

	cases := []struct {
		name       string
		cust       *customer.Customer
		workspace  string
		wantDenied bool
		wantTag    string // a tag expected on the audit row when denied
	}{
		{"nil customer fails closed", nil, prodWS, true, "blocked"},
		{"active prod allowed", &customer.Customer{Active: true}, prodWS, false, ""},
		{"blocked beats activation on prod", &customer.Customer{Blocked: true, Active: true}, prodWS, true, "admin"},
		{"blocked on sandbox still denied", &customer.Customer{Blocked: true, Active: true}, sandboxWS, true, "admin"},
		{"inactive prod blocked", &customer.Customer{Active: false}, prodWS, true, "activation_gate"},
		{"inactive sandbox allowed", &customer.Customer{Active: false}, sandboxWS, false, ""},
		{"active sandbox allowed", &customer.Customer{Active: true}, sandboxWS, false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := customerGate(tc.cust, tc.workspace, sandboxWS)
			if got.Denied != tc.wantDenied {
				t.Fatalf("customerGate denied=%v, want %v (result=%+v)", got.Denied, tc.wantDenied, got)
			}
			if !tc.wantDenied {
				return
			}
			if got.StatusCode != 403 {
				t.Errorf("denied StatusCode=%d, want 403", got.StatusCode)
			}
			found := false
			for _, tag := range got.Tags {
				if tag == tc.wantTag {
					found = true
				}
			}
			if !found {
				t.Errorf("denied Tags=%v, want to contain %q", got.Tags, tc.wantTag)
			}
		})
	}
}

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
