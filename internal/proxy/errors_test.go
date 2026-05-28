package proxy

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/onkernel/kernel/internal/plan"
)

func TestNextMonthUTC(t *testing.T) {
	cases := []struct {
		now  string
		want string
	}{
		{"2026-05-22T15:30:00Z", "2026-06-01T00:00:00Z"},
		{"2026-12-31T23:59:59Z", "2027-01-01T00:00:00Z"},
		{"2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"},
		// Boundary: feb 28 in a non-leap year → mar 1
		{"2026-02-28T12:00:00Z", "2026-03-01T00:00:00Z"},
	}
	for _, c := range cases {
		now, _ := time.Parse(time.RFC3339, c.now)
		if got := NextMonthUTC(now); got != c.want {
			t.Errorf("NextMonthUTC(%s) = %s, want %s", c.now, got, c.want)
		}
	}
}

func TestNewPlanLimitExceeded_Shape(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2026-05-22T10:00:00Z")
	body := NewPlanLimitExceeded(LimitActions, plan.TierPro, 50_000, 50_000, now)

	if body.Code != CodePlanLimitExceeded {
		t.Errorf("Code = %q, want %q", body.Code, CodePlanLimitExceeded)
	}
	if body.Limit != LimitActions {
		t.Errorf("Limit = %q, want %q", body.Limit, LimitActions)
	}
	if body.Tier != "Pro" {
		t.Errorf("Tier = %q, want %q (normalized)", body.Tier, "Pro")
	}
	if body.Current != 50_000 || body.Cap != 50_000 {
		t.Errorf("Current/Cap = %d/%d, want 50000/50000", body.Current, body.Cap)
	}
	if body.ResetAt != "2026-06-01T00:00:00Z" {
		t.Errorf("ResetAt = %q, want first of next month UTC", body.ResetAt)
	}
	if !strings.Contains(body.UpgradeURL, "/pricing#enterprise") {
		t.Errorf("UpgradeURL = %q, expected enterprise anchor", body.UpgradeURL)
	}
	if body.Message == "" {
		t.Error("Message should not be empty")
	}
}

func TestNewPlanLimitExceeded_NormalizesLegacyTier(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2026-05-22T10:00:00Z")
	body := NewPlanLimitExceeded(LimitActions, plan.TierScale, 100, 100, now)
	// TierScale is a legacy alias for Pro — make sure the response shows "Pro".
	if body.Tier != "Pro" {
		t.Errorf("Tier = %q, want %q (TierScale should normalize)", body.Tier, "Pro")
	}
}

func TestNewPlanCeilingHit_Shape(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2026-05-22T10:00:00Z")
	body := NewPlanCeilingHit(plan.TierPro, 150_000, 150_000, now)
	if body.Code != CodePlanCeilingHit {
		t.Errorf("Code = %q, want %q", body.Code, CodePlanCeilingHit)
	}
	if body.Limit != LimitActions {
		t.Errorf("Limit = %q, want %q (ceiling only applies to actions)", body.Limit, LimitActions)
	}
	if !strings.Contains(body.UpgradeURL, "enterprise") {
		t.Error("Ceiling-hit upgrade URL should point at enterprise tier")
	}
}

func TestNewFeatureNotInTier_AnchorPicksTier(t *testing.T) {
	// Feature gated to Pro → URL anchor is #pro
	pro := NewFeatureNotInTier("tamper_evident_logs", plan.TierSandbox, plan.TierPro)
	if !strings.HasSuffix(pro.UpgradeURL, "#pro") {
		t.Errorf("Pro-required feature: UpgradeURL = %q, want #pro anchor", pro.UpgradeURL)
	}

	// Feature gated to Enterprise → URL anchor is #enterprise
	ent := NewFeatureNotInTier("byok_encryption", plan.TierPro, plan.TierEnterprise)
	if !strings.HasSuffix(ent.UpgradeURL, "#enterprise") {
		t.Errorf("Enterprise-required feature: UpgradeURL = %q, want #enterprise anchor", ent.UpgradeURL)
	}

	if ent.CurrentTier != "Pro" || ent.RequiredTier != "Enterprise" {
		t.Errorf("CurrentTier/RequiredTier = %q/%q, want Pro/Enterprise", ent.CurrentTier, ent.RequiredTier)
	}
}

func TestNewSoftWarning_PercentageInMessage(t *testing.T) {
	w := NewSoftWarning(LimitActions, 100_000, 150_000)
	if w.Code != CodePlanSoftWarning {
		t.Errorf("Code = %q, want %q", w.Code, CodePlanSoftWarning)
	}
	if !strings.Contains(w.Message, "66%") {
		t.Errorf("Message should contain '66%%' (100000/150000), got: %q", w.Message)
	}
}

func TestNewSoftWarning_HandlesZeroCap(t *testing.T) {
	// Defensive: don't divide by zero if a caller passes 0 cap.
	w := NewSoftWarning(LimitActions, 5, 0)
	if !strings.Contains(w.Message, "0%") {
		t.Errorf("Zero cap should produce 0%% message, got: %q", w.Message)
	}
}

func TestWriteError_StatusAndEnvelope(t *testing.T) {
	rec := httptest.NewRecorder()
	body := NewPlanLimitExceeded(LimitActions, plan.TierPro, 50_000, 50_000, time.Now())
	WriteError(rec, 402, body)

	if rec.Code != 402 {
		t.Errorf("status = %d, want 402", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}

	var env ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("body did not decode as ErrorEnvelope: %v\nbody: %s", err, rec.Body.String())
	}
	if env.Error == nil {
		t.Fatal("envelope.Error is nil — SDK would not see a structured error")
	}
	if env.Error.Code != CodePlanLimitExceeded {
		t.Errorf("envelope.Error.Code = %q, want %q", env.Error.Code, CodePlanLimitExceeded)
	}
}

func TestWritePlanLimitExceeded_Uses402(t *testing.T) {
	rec := httptest.NewRecorder()
	WritePlanLimitExceeded(rec, LimitActions, plan.TierPro, 50_000, 50_000)
	// Per pricing spec §2.3, quota exhaustion is 402 Payment Required.
	if rec.Code != 402 {
		t.Errorf("status = %d, want 402 (Payment Required)", rec.Code)
	}
}

func TestWritePlanCountLimit_Uses403(t *testing.T) {
	rec := httptest.NewRecorder()
	WritePlanCountLimit(rec, LimitAgents, plan.TierSandbox, 5, 5)
	// Spec §2.3: count limits are 403 Forbidden.
	if rec.Code != 403 {
		t.Errorf("status = %d, want 403 (Forbidden)", rec.Code)
	}

	var env ErrorEnvelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Error == nil || env.Error.ResetAt != "" {
		t.Error("count limits must not carry ResetAt (they're not time-windowed)")
	}
}

func TestWriteFeatureNotInTier_Uses400(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteFeatureNotInTier(rec, "byok_encryption", plan.TierPro, plan.TierEnterprise)
	if rec.Code != 400 {
		t.Errorf("status = %d, want 400 (Bad Request)", rec.Code)
	}
}

func TestWritePlanApprovalLimit_Uses503(t *testing.T) {
	rec := httptest.NewRecorder()
	WritePlanApprovalLimit(rec, plan.TierSandbox, 10, 10)
	// Spec §2.3: pending-approvals saturation is 503 (retryable).
	if rec.Code != 503 {
		t.Errorf("status = %d, want 503 (Service Unavailable)", rec.Code)
	}
}

func TestWriteWarningHeader_EscapesQuotes(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteWarningHeader(rec, WarningBody{Message: `path "to" /thing\with\backslash`})
	got := rec.Header().Get("Warning")
	// Must be a valid quoted-string per RFC 7234: quotes and backslashes escaped.
	if !strings.Contains(got, `\"to\"`) {
		t.Errorf("Warning header did not escape inner quotes: %q", got)
	}
	if !strings.Contains(got, `\\with\\backslash`) {
		t.Errorf("Warning header did not escape backslashes: %q", got)
	}
	if !strings.HasPrefix(got, `299 kernel "`) {
		t.Errorf("Warning header missing RFC 7234 prefix: %q", got)
	}
}
