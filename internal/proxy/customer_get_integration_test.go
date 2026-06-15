//go:build integration

// GET /api/customer — the dashboard's Business Profile / Billing / theme source.
// Asserts the handler returns the customer's own record as a SAFE projection
// (no secrets), scoped to the JWT customer, and 401 without one.
//
//	Run with: TEST_DATABASE_URL=postgres://localhost/onkernel_test?sslmode=disable \
//	          go test -tags=integration ./internal/proxy/...
package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/auth"
	"github.com/onkernel/kernel/internal/plan"
)

func TestGetCustomer_ReturnsScopedProjection(t *testing.T) {
	e := setupEnv(t)
	defer e.close()
	_ = e.seedCustomerWithAgent(t, "profile-co", plan.TierEnterprise)

	req := httptest.NewRequest(http.MethodGet, "/api/customer", nil)
	req = req.WithContext(context.WithValue(req.Context(), auth.CustomerIDKey, "profile-co"))
	rec := httptest.NewRecorder()
	e.built.Handler.HandleGetCustomer(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	// Fields the dashboard reads.
	if body["id"] != "profile-co" {
		t.Fatalf("id = %v, want profile-co", body["id"])
	}
	if body["name"] != "Test profile-co" {
		t.Fatalf("name = %v, want 'Test profile-co'", body["name"])
	}
	if body["plan_tier"] != string(plan.TierEnterprise) {
		t.Fatalf("plan_tier = %v, want %s", body["plan_tier"], plan.TierEnterprise)
	}
	if _, ok := body["created_at"].(string); !ok {
		t.Fatalf("created_at missing/!string: %v", body["created_at"])
	} else if _, err := time.Parse(time.RFC3339, body["created_at"].(string)); err != nil {
		t.Fatalf("created_at not RFC3339: %v", err)
	}
	if _, ok := body["dashboard_theme"]; !ok {
		t.Fatal("dashboard_theme key missing (theme selector reads it)")
	}

	// Secrets must NOT cross to the client.
	for _, leak := range []string{"webhook_secret", "public_key_pem", "slack_webhook_url", "notes"} {
		if _, present := body[leak]; present {
			t.Fatalf("response leaked %q — GET /api/customer must be a safe projection", leak)
		}
	}
}

func TestGetCustomer_UnauthenticatedIs401(t *testing.T) {
	e := setupEnv(t)
	defer e.close()

	req := httptest.NewRequest(http.MethodGet, "/api/customer", nil) // no CustomerIDKey in context
	rec := httptest.NewRecorder()
	e.built.Handler.HandleGetCustomer(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}
