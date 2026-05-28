// Package proxy — typed structured error envelope.
//
// Pricing spec §2.4 prescribes a single response shape for every plan-limit
// denial and feature-gate refusal. SDKs (PR2 step B8) parse `error.code` to
// route to the right exception class; humans read `error.message`. Keep this
// file the single source of truth — if a handler ever writes a free-form 4xx
// for a plan / feature case, the SDK will fall back to a generic HTTPError
// and customers lose their typed catch.
//
// Status codes per spec §2.3:
//   402 Payment Required — quota exhaustion (actions, ai_drafts), ceiling hit
//   403 Forbidden        — count limits (agents, policies, targets, seats)
//   503 Service Unavail. — pending-approvals saturation (retry-able)
//   400 Bad Request      — feature gated to a higher tier
//
// Helpers return ErrorBody so the caller can either compose with extra fields
// or hand straight to Write. New endpoints should prefer the high-level
// Write* wrappers; legacy endpoints migrate one at a time.
package proxy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/onkernel/kernel/internal/plan"
)

// MarketingBaseURL is the host customer-facing upgrade links resolve against.
// Package-level so cmd/proxy/main.go can override it via env var without each
// helper signature growing a parameter.
var MarketingBaseURL = "https://kernel.so"

// Error codes — keep stable, SDKs match on these literal strings.
const (
	CodePlanLimitExceeded = "plan_limit_exceeded"
	CodePlanCeilingHit    = "plan_ceiling_hit"
	CodeFeatureNotInTier  = "feature_not_in_tier"
	CodePlanSoftWarning   = "plan_soft_warning"
)

// Limit dimension strings — used in both ErrorBody.Limit and WarningBody.Limit.
// Same vocabulary as plan.Manager.IncrementUsage so callers can pass through.
const (
	LimitActions     = "actions"
	LimitAgents      = "agents"
	LimitPolicies    = "policies"
	LimitApprovals   = "approvals"
	LimitTargets     = "targets"
	LimitSeats       = "seats"
	LimitAIDrafts    = "ai_drafts"
)

// ErrorEnvelope is the top-level JSON for every plan / feature denial.
//   {"error": {...}}
type ErrorEnvelope struct {
	Error *ErrorBody `json:"error,omitempty"`
}

// ErrorBody carries every field the spec §2.4 enumerates. Fields are
// omitempty so the JSON stays minimal — e.g. `plan_limit_exceeded` includes
// Limit/Current/Cap/ResetAt; `feature_not_in_tier` includes Feature/
// CurrentTier/RequiredTier. The Code field discriminates which subset is
// populated.
type ErrorBody struct {
	Code         string `json:"code"`
	Limit        string `json:"limit,omitempty"`
	Tier         string `json:"tier,omitempty"`
	Current      int    `json:"current,omitempty"`
	Cap          int    `json:"cap,omitempty"`
	ResetAt      string `json:"reset_at,omitempty"`
	Feature      string `json:"feature,omitempty"`
	CurrentTier  string `json:"current_tier,omitempty"`
	RequiredTier string `json:"required_tier,omitempty"`
	UpgradeURL   string `json:"upgrade_url,omitempty"`
	Message      string `json:"message"`
}

// WarningEnvelope is the response body partner of the RFC 7234 Warning
// header. Spec §2.4 says the warning rides alongside the normal `result`
// payload so the SDK can surface it without breaking the integration:
//   {"warning": {...}, "result": {...}}
type WarningEnvelope struct {
	Warning *WarningBody `json:"warning,omitempty"`
}

// WarningBody mirrors ErrorBody's quota fields. Not an error — request
// succeeded; the SDK should fire its on_plan_soft_warning callback.
type WarningBody struct {
	Code    string `json:"code"`
	Limit   string `json:"limit"`
	Current int    `json:"current"`
	Cap     int    `json:"cap"`
	Message string `json:"message"`
}

// NextMonthUTC returns the first instant of next calendar month in UTC,
// formatted as RFC3339. Used for ResetAt on monthly quota errors. Exposed for
// tests; production callers should use the wrapper helpers below.
func NextMonthUTC(now time.Time) string {
	n := now.UTC()
	next := time.Date(n.Year(), n.Month()+1, 1, 0, 0, 0, 0, time.UTC)
	return next.Format(time.RFC3339)
}

// NewPlanLimitExceeded builds the ErrorBody for a monthly quota exhaustion.
// `limit` is a Limit* constant. `current` and `cap` are the metered counts
// (current is typically equal to cap at the moment of denial).
func NewPlanLimitExceeded(limit string, tier plan.PlanTier, current, cap int, now time.Time) ErrorBody {
	return ErrorBody{
		Code:       CodePlanLimitExceeded,
		Limit:      limit,
		Tier:       string(plan.NormalizeTier(tier)),
		Current:    current,
		Cap:        cap,
		ResetAt:    NextMonthUTC(now),
		UpgradeURL: MarketingBaseURL + "/pricing#enterprise",
		Message:    fmt.Sprintf("Monthly %s quota exhausted (%d / %d). Talk to us about Enterprise: %s/contact", limit, current, cap, MarketingBaseURL),
	}
}

// NewPlanCeilingHit builds the ErrorBody for a Pro tier hard-ceiling hit —
// distinct from plan_limit_exceeded because it's the upgrade-to-Enterprise
// signal, not the upgrade-to-Pro signal. Always uses the actions limit (only
// the ActionsPerMonth dimension has a ceiling per spec §2.2).
func NewPlanCeilingHit(tier plan.PlanTier, current, cap int, now time.Time) ErrorBody {
	return ErrorBody{
		Code:       CodePlanCeilingHit,
		Limit:      LimitActions,
		Tier:       string(plan.NormalizeTier(tier)),
		Current:    current,
		Cap:        cap,
		ResetAt:    NextMonthUTC(now),
		UpgradeURL: MarketingBaseURL + "/pricing#enterprise",
		Message:    fmt.Sprintf("Hard ceiling reached (%d / %d actions this month). Contact sales for Enterprise pricing: %s/contact", current, cap, MarketingBaseURL),
	}
}

// NewFeatureNotInTier builds the ErrorBody for a feature gated to a higher
// tier (envelope encryption on Sandbox, BYOK on non-Enterprise, etc).
func NewFeatureNotInTier(feature string, currentTier, requiredTier plan.PlanTier) ErrorBody {
	required := string(plan.NormalizeTier(requiredTier))
	anchor := "#pro"
	if requiredTier == plan.TierEnterprise {
		anchor = "#enterprise"
	}
	return ErrorBody{
		Code:         CodeFeatureNotInTier,
		Feature:      feature,
		CurrentTier:  string(plan.NormalizeTier(currentTier)),
		RequiredTier: required,
		UpgradeURL:   MarketingBaseURL + "/pricing" + anchor,
		Message:      fmt.Sprintf("%q requires the %s tier (you're on %s).", feature, required, plan.NormalizeTier(currentTier)),
	}
}

// NewSoftWarning builds the WarningBody for the soft-warning threshold crossing.
// Caller embeds it in the response and sets the Warning header via WriteWarningHeader.
func NewSoftWarning(limit string, current, cap int) WarningBody {
	pct := 0
	if cap > 0 {
		pct = (current * 100) / cap
	}
	return WarningBody{
		Code:    CodePlanSoftWarning,
		Limit:   limit,
		Current: current,
		Cap:     cap,
		Message: fmt.Sprintf("You've used %d%% of your monthly %s quota (%d / %d). Talk to us about Enterprise: %s/contact", pct, limit, current, cap, MarketingBaseURL),
	}
}

// WriteError serialises an ErrorBody as the standard envelope and writes it
// with the given status. Sets Content-Type and logs at debug level so any
// 4xx with structured body shows up in the audit trail context.
func WriteError(w http.ResponseWriter, status int, body ErrorBody) {
	env := ErrorEnvelope{Error: &body}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(env); err != nil {
		slog.Warn("errors.WriteError: encode failed", "error", err, "code", body.Code)
	}
}

// WritePlanLimitExceeded is the one-call helper for monthly quota denials.
// Uses HTTP 402 Payment Required per spec §2.3 for actions/ai_drafts.
func WritePlanLimitExceeded(w http.ResponseWriter, limit string, tier plan.PlanTier, current, cap int) {
	WriteError(w, http.StatusPaymentRequired, NewPlanLimitExceeded(limit, tier, current, cap, time.Now()))
}

// WritePlanCeilingHit is the one-call helper for the Pro hard-ceiling. Always 402.
func WritePlanCeilingHit(w http.ResponseWriter, tier plan.PlanTier, current, cap int) {
	WriteError(w, http.StatusPaymentRequired, NewPlanCeilingHit(tier, current, cap, time.Now()))
}

// WriteFeatureNotInTier is the one-call helper for tier-gated features.
// Spec §2.3 uses 400 Bad Request rather than 403 — the request itself was
// malformed for the customer's tier, not unauthenticated.
func WriteFeatureNotInTier(w http.ResponseWriter, feature string, currentTier, requiredTier plan.PlanTier) {
	WriteError(w, http.StatusBadRequest, NewFeatureNotInTier(feature, currentTier, requiredTier))
}

// WritePlanCountLimit is the helper for count limits (agents, policies,
// targets, seats). Uses 403 per spec §2.3. No reset_at — these aren't
// time-windowed.
func WritePlanCountLimit(w http.ResponseWriter, limit string, tier plan.PlanTier, current, cap int) {
	body := ErrorBody{
		Code:       CodePlanLimitExceeded,
		Limit:      limit,
		Tier:       string(plan.NormalizeTier(tier)),
		Current:    current,
		Cap:        cap,
		UpgradeURL: MarketingBaseURL + "/pricing#pro",
		Message:    fmt.Sprintf("%s limit reached (%d / %d) on %s. Upgrade for more.", limit, current, cap, plan.NormalizeTier(tier)),
	}
	WriteError(w, http.StatusForbidden, body)
}

// WritePlanApprovalLimit is the helper for pending-approval saturation. 503
// because it's retry-able — pending approvals drain as humans review them.
func WritePlanApprovalLimit(w http.ResponseWriter, tier plan.PlanTier, current, cap int) {
	body := ErrorBody{
		Code:       CodePlanLimitExceeded,
		Limit:      LimitApprovals,
		Tier:       string(plan.NormalizeTier(tier)),
		Current:    current,
		Cap:        cap,
		UpgradeURL: MarketingBaseURL + "/pricing#pro",
		Message:    fmt.Sprintf("Pending approvals queue full (%d / %d). Resolve some, or upgrade for unlimited.", current, cap),
	}
	WriteError(w, http.StatusServiceUnavailable, body)
}

// WriteWarningHeader sets the RFC 7234 Warning header so SDKs without JSON
// parsing of the soft-warning body can still surface the upgrade nudge.
// Code 299 = "Miscellaneous persistent warning"; agent = "kernel".
func WriteWarningHeader(w http.ResponseWriter, warning WarningBody) {
	w.Header().Add("Warning", fmt.Sprintf(`299 kernel "%s"`, escapeQuotes(warning.Message)))
}

func escapeQuotes(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' {
			out = append(out, '\\')
		}
		out = append(out, s[i])
	}
	return string(out)
}
