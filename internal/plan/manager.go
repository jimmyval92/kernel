package plan

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"
)

type PlanTier string

const (
	TierSandbox    PlanTier = "Sandbox"
	TierPro        PlanTier = "Pro"
	TierEnterprise PlanTier = "Enterprise"

	// Legacy aliases for migration compatibility — DB rows may still contain these values.
	TierSeed  PlanTier = "Seed"
	TierScale PlanTier = "Scale"
)

// NormalizeTier maps legacy plan_tier values to the canonical Sandbox/Pro/Enterprise
// names. It is the load-bearing rename-without-migration helper called out in
// AGENT_BRIEFING.md — silent breakage is catastrophic (every plan check returns
// the wrong tier). When this function is updated, update its unit test in
// manager_test.go and the DEFAULT clause on customers.plan_tier in the same PR
// per the briefing's "DEFAULT drift" lesson.
func NormalizeTier(t PlanTier) PlanTier {
	switch t {
	case TierSeed:
		return TierSandbox
	case TierScale:
		return TierPro
	default:
		return t
	}
}

type PlanLimits struct {
	Name                string `json:"name"`
	MaxAgents           int    `json:"max_agents"`
	MaxActionsPerMonth  int    `json:"max_actions_per_month"`
	MaxPoliciesTotal    int    `json:"max_policies_total"`
	MaxPoliciesPerAgent int    `json:"max_policies_per_agent"`
	MaxWebhookTargets   int    `json:"max_webhook_targets"`
	MaxPendingApprovals int    `json:"max_pending_approvals"`
	MaxUsers            int    `json:"max_users"`
	AuditRetentionDays  int    `json:"audit_retention_days"`

	// Pricing v1 spec §2.2 additions. Zero/false are valid Sandbox values for
	// most of these — read the per-tier defaults below rather than relying on
	// type defaults.
	MaxAIPolicyDraftsPerMonth int `json:"max_ai_policy_drafts_per_month"` // -1 unlimited, 0 disabled
	OverageCentsPerAction     int `json:"overage_cents_per_action"`       // 0 = hard stop at quota
	HardActionCeiling         int `json:"hard_action_ceiling"`            // -1 = no ceiling
	SoftWarningThreshold      int `json:"soft_warning_threshold"`         // -1 = no warning

	EncryptionEnabled  bool `json:"encryption_enabled"`
	TamperEvidentLogs  bool `json:"tamper_evident_logs"`
	BudgetCapsEnabled  bool `json:"budget_caps_enabled"`
	BYOKEncryption     bool `json:"byok_encryption"`
	CustomScannerRules bool `json:"custom_scanner_rules"`
	SSO                bool `json:"sso"`
	OnPremDeployment   bool `json:"on_prem_deployment"`
	SOC2ReportAccess   bool `json:"soc2_report_access"`

	BlueprintLibraryAccess string `json:"blueprint_library_access"` // "preview" | "full" | "full-custom"

	UptimeSLABps    int `json:"uptime_sla_bps"`    // basis points, e.g. 9990 = 99.90%
	SupportSLAHours int `json:"support_sla_hours"` // 0 = community only

	AllowedRegions        []string `json:"allowed_regions"`
	AllowedWorkspaceKinds []string `json:"allowed_workspace_kinds"`

	UnlockedGuardrails    []string `json:"unlocked_guardrails"`
	UnlockedControlGroups []string `json:"unlocked_control_groups"`
}

var allGuardrails = []string{"pii", "secrets", "injection", "code", "exfiltration"}

// Tiers is the source of truth for per-tier limits. Numbers come from the
// pricing spec at kernel-docs/pricing/tiers-v1.md §2.2 — when that doc moves,
// move these together (and update manager_test.go's spot-check assertions).
var Tiers = map[PlanTier]PlanLimits{
	TierSandbox: {
		Name:               "Sandbox",
		MaxAgents:          5,
		MaxActionsPerMonth: 5_000,
		MaxPoliciesTotal:   15,
		// Bumped 3 → 5 on 2026-05-27. The original value of 3 was too
		// restrictive for realistic policy shapes — even a basic refund-bot
		// needs (auto-allow under threshold, escalate above, allow one or
		// two adjacent actions, catch-all DENY) = 4-5 rules. Hit during
		// demo prep when `make sandbox-agent` failed against the
		// starter-refund-bot template; would have hit any real Sandbox
		// customer day one. Pro stays at 10.
		MaxPoliciesPerAgent:       5,
		MaxWebhookTargets:         1,
		MaxPendingApprovals:       10,
		MaxUsers:                  0, // unlimited per AGENT_BRIEFING.md "Unlimited teammates in sandbox" rule
		AuditRetentionDays:        7,
		MaxAIPolicyDraftsPerMonth: 0, // feature gated off entirely
		OverageCentsPerAction:     0, // hard stop, no overage allowed
		HardActionCeiling:         5_000,
		SoftWarningThreshold:      4_000,
		EncryptionEnabled:         true, // pricing spec §1.2 change 1: same wire format as Pro
		TamperEvidentLogs:         false,
		BudgetCapsEnabled:         false,
		BYOKEncryption:            false,
		CustomScannerRules:        false,
		SSO:                       false,
		OnPremDeployment:          false,
		SOC2ReportAccess:          false,
		BlueprintLibraryAccess:    "preview",
		UptimeSLABps:              0,
		SupportSLAHours:           0,
		AllowedRegions:            []string{"us"},
		AllowedWorkspaceKinds:     []string{"sandbox"},
		UnlockedGuardrails:        allGuardrails,
		UnlockedControlGroups:     []string{"quota", "circuit_breaker"},
	},
	TierPro: {
		Name:                      "Pro",
		MaxAgents:                 25,
		MaxActionsPerMonth:        50_000,
		MaxPoliciesTotal:          250,
		MaxPoliciesPerAgent:       10,
		MaxWebhookTargets:         5,
		MaxPendingApprovals:       0, // unlimited
		MaxUsers:                  10,
		AuditRetentionDays:        90,
		MaxAIPolicyDraftsPerMonth: 25,
		OverageCentsPerAction:     5,
		HardActionCeiling:         150_000,
		SoftWarningThreshold:      100_000,
		EncryptionEnabled:         true,
		TamperEvidentLogs:         true,
		BudgetCapsEnabled:         true,
		BYOKEncryption:            false,
		CustomScannerRules:        false,
		SSO:                       false,
		OnPremDeployment:          false,
		SOC2ReportAccess:          false,
		BlueprintLibraryAccess:    "full",
		UptimeSLABps:              9990,
		SupportSLAHours:           48,
		AllowedRegions:            []string{"us"},
		AllowedWorkspaceKinds:     []string{"sandbox", "prod"},
		UnlockedGuardrails:        allGuardrails,
		UnlockedControlGroups:     []string{"quota", "budget", "circuit_breaker"},
	},
	TierEnterprise: {
		Name:                      "Enterprise",
		MaxAgents:                 0, // unlimited
		MaxActionsPerMonth:        0, // unlimited (per-contract)
		MaxPoliciesTotal:          0,
		MaxPoliciesPerAgent:       0,
		MaxWebhookTargets:         0,
		MaxPendingApprovals:       0,
		MaxUsers:                  0,
		AuditRetentionDays:        365,
		MaxAIPolicyDraftsPerMonth: -1, // unlimited
		OverageCentsPerAction:     0,  // negotiated per contract
		HardActionCeiling:         -1, // no ceiling
		SoftWarningThreshold:      -1,
		EncryptionEnabled:         true,
		TamperEvidentLogs:         true,
		BudgetCapsEnabled:         true,
		BYOKEncryption:            true,
		CustomScannerRules:        true,
		SSO:                       true,
		OnPremDeployment:          true,
		SOC2ReportAccess:          true,
		BlueprintLibraryAccess:    "full-custom",
		UptimeSLABps:              9995,
		SupportSLAHours:           4,
		AllowedRegions:            []string{"us", "eu", "multi"},
		AllowedWorkspaceKinds:     []string{"sandbox", "prod"},
		UnlockedGuardrails:        allGuardrails,
		UnlockedControlGroups:     []string{"quota", "budget", "circuit_breaker"},
	},
}

// Manager is the entry point for tier-aware checks and quota enforcement.
// db is required for usage-counter methods (CheckActionAllowed, QuotaUsage,
// IncrementUsage); the read-only methods (LimitsFor, Allows, IsEncryption-
// Allowed) work without it, so tests that don't exercise the counter can
// construct a Manager with a nil db.
type Manager struct {
	db *sql.DB
}

func NewManager(db *sql.DB) *Manager {
	return &Manager{db: db}
}

// GetLimits returns the limits for a tier or an error if the tier is unknown.
// Most enforcement code should call LimitsFor instead — it fails closed to
// Sandbox and logs a warning rather than returning an error the caller might
// drop. GetLimits is retained for callers that need to distinguish "unknown
// tier" from "valid tier with zero limits" (the dashboard tier page, etc).
func (m *Manager) GetLimits(tier PlanTier) (PlanLimits, error) {
	tier = NormalizeTier(tier)
	limits, ok := Tiers[tier]
	if !ok {
		return PlanLimits{}, fmt.Errorf("invalid plan tier: %s", tier)
	}
	return limits, nil
}

// LimitsFor returns the limits for a tier, defaulting to Sandbox limits when
// the tier is unknown. This is the safer entry point pricing spec §2.2
// mandates for enforcement code — an unknown tier should fail closed (most
// restrictive), not fail open or panic.
func (m *Manager) LimitsFor(tier PlanTier) PlanLimits {
	normalized := NormalizeTier(tier)
	if limits, ok := Tiers[normalized]; ok {
		return limits
	}
	slog.Warn("unknown plan tier; falling back to Sandbox limits", "tier", tier)
	return Tiers[TierSandbox]
}

func (m *Manager) CheckAgentLimit(currentAgents int, tier PlanTier) error {
	limits, err := m.GetLimits(tier)
	if err != nil {
		return err
	}
	if limits.MaxAgents > 0 && currentAgents >= limits.MaxAgents {
		return fmt.Errorf("agent limit reached (%d). upgrade to Pro for more agents", limits.MaxAgents)
	}
	return nil
}

func (m *Manager) CheckPolicyLimit(currentTotal, currentPerAgent int, tier PlanTier) error {
	limits, err := m.GetLimits(tier)
	if err != nil {
		return err
	}

	if limits.MaxPoliciesTotal > 0 && currentTotal >= limits.MaxPoliciesTotal {
		return fmt.Errorf("total policy limit reached (%d). upgrade to Pro for more", limits.MaxPoliciesTotal)
	}

	if limits.MaxPoliciesPerAgent > 0 && currentPerAgent >= limits.MaxPoliciesPerAgent {
		return fmt.Errorf("per-agent policy limit reached (%d). upgrade for more granular control", limits.MaxPoliciesPerAgent)
	}

	return nil
}

func (m *Manager) CheckActionLimit(currentMonthlyActions int, tier PlanTier) error {
	limits, err := m.GetLimits(tier)
	if err != nil {
		return err
	}
	if limits.MaxActionsPerMonth > 0 && currentMonthlyActions >= limits.MaxActionsPerMonth {
		return fmt.Errorf("monthly action limit reached (%d). upgrade to Pro for higher volume", limits.MaxActionsPerMonth)
	}
	return nil
}

func (m *Manager) IsGuardrailUnlocked(guardrail string, tier PlanTier) bool {
	limits, err := m.GetLimits(tier)
	if err != nil {
		return false
	}
	for _, g := range limits.UnlockedGuardrails {
		if g == guardrail {
			return true
		}
	}
	return false
}

func (m *Manager) IsControlGroupUnlocked(controlGroup string, tier PlanTier) bool {
	limits, err := m.GetLimits(tier)
	if err != nil {
		return false
	}
	for _, cg := range limits.UnlockedControlGroups {
		if cg == controlGroup {
			return true
		}
	}
	return false
}

func (m *Manager) IsEncryptionAllowed(tier PlanTier) bool {
	limits, err := m.GetLimits(tier)
	if err != nil {
		return false
	}
	return limits.EncryptionEnabled
}

// IsExecutionVerificationAllowed gates the GOV-V-01 egress reconciliation
// (execution-verification-v1.md §2). Sandbox: never. Enterprise: always
// (bundled). Pro: only with the per-customer add-on flag (customerFlagEnabled),
// which the caller reads per-request off the customer row so an admin override
// takes effect immediately. Mirrors the IsEncryptionAllowed gate shape.
func (m *Manager) IsExecutionVerificationAllowed(tier PlanTier, customerFlagEnabled bool) bool {
	switch NormalizeTier(tier) {
	case TierEnterprise:
		return true
	case TierPro:
		return customerFlagEnabled
	default:
		return false
	}
}

// Feature names — kept as constants so handlers and the audit emitter match
// on a single vocabulary. Mirror these in any SDK error-class documentation.
const (
	FeatureEncryption        = "envelope_encryption"
	FeatureTamperEvidentLogs = "tamper_evident_logs"
	FeatureBudgetCaps        = "budget_caps"
	FeatureBYOK              = "byok_encryption"
	FeatureCustomScanners    = "custom_scanner_rules"
	FeatureSSO               = "sso"
	FeatureOnPrem            = "on_prem_deployment"
	FeatureSOC2Report        = "soc2_report_access"
)

// Allows checks a boolean feature against a tier. No DB call — pure read off
// the Tiers map. Used by handlers to gate envelope encryption, BYOK, etc.
// before the request reaches the underlying machinery.
//
// Returns (allowed, requiredTier). When allowed=false, requiredTier names the
// minimum tier on which the feature is enabled, so the caller can render an
// upgrade prompt without reimplementing the feature → tier mapping.
func (m *Manager) Allows(tier PlanTier, feature string) (bool, PlanTier) {
	limits := m.LimitsFor(tier)
	on := featureFlag(limits, feature)
	if on {
		return true, ""
	}
	// Find the cheapest tier where the feature is on.
	for _, t := range []PlanTier{TierPro, TierEnterprise} {
		if featureFlag(Tiers[t], feature) {
			return false, t
		}
	}
	// Feature not enabled on any tier — treat as Enterprise-only by default.
	return false, TierEnterprise
}

func featureFlag(l PlanLimits, feature string) bool {
	switch feature {
	case FeatureEncryption:
		return l.EncryptionEnabled
	case FeatureTamperEvidentLogs:
		return l.TamperEvidentLogs
	case FeatureBudgetCaps:
		return l.BudgetCapsEnabled
	case FeatureBYOK:
		return l.BYOKEncryption
	case FeatureCustomScanners:
		return l.CustomScannerRules
	case FeatureSSO:
		return l.SSO
	case FeatureOnPrem:
		return l.OnPremDeployment
	case FeatureSOC2Report:
		return l.SOC2ReportAccess
	}
	return false
}

// UsageResult is what CheckActionAllowed / CheckAIDraftAllowed return on
// success. CrossedSoftWarning is true when this single increment took the
// counter from below to at-or-above SoftWarningCap, so the caller knows to
// emit the Warning header + plan_soft_warning audit event exactly once at the
// crossing (not on every request afterwards).
//
// InOverage is true when NewValue > Cap, i.e. the request was allowed but it
// counts toward overage billing (Pro tier between 50k and 150k actions). The
// handler tags the audit entry `metered_overage` so billing can sum it later.
type UsageResult struct {
	Limit              string
	NewValue           int
	Cap                int
	SoftWarningCap     int
	CrossedSoftWarning bool
	InOverage          bool
	ResetAt            time.Time // first instant of next calendar month UTC
}

// CheckActionAllowed atomically checks the monthly action quota + hard
// ceiling, increments the counter on success, and returns a UsageResult. On
// denial returns *PlanLimitError (with CeilingHit set if the hard ceiling
// triggered, vs the monthly cap).
//
// Single Postgres round trip. The UPDATE's WHERE clause double-checks the
// limit so a concurrent increment can't slip past — at worst two near-
// simultaneous requests both see the same pre-value and both succeed; the
// spec §2.6 PERF NOTE accepts a few-hundred-extra-actions race as the cost of
// keeping this in the hot path.
//
// PERF NOTE: CheckActionAllowed is in the hot path of every /v1/agent-action
// and /v1/execute. Current impl: single UPDATE+RETURNING on
// workspaces.actions_used_this_period. Becomes a problem at: ~100 RPS
// sustained with >100 active workspaces, p99 drifts past 50ms. Fix: Redis
// counter + lazy postgres write every 60s. Hard ceiling stays in PG for
// correctness.
func (m *Manager) CheckActionAllowed(ctx context.Context, workspaceID string, tier PlanTier) (*UsageResult, error) {
	return m.CheckActionAllowedWithOverride(ctx, workspaceID, tier, 0)
}

// CheckActionAllowedWithOverride lets the caller bump the hard ceiling for a
// specific request via the per-customer ActionCeilingOverride (admin-set,
// pricing spec §1.4 mitigation). overrideCeiling <= 0 means "use the tier
// default"; > 0 replaces the tier ceiling for this request only. The cap
// (overage entry point) is unchanged — only the deny boundary moves.
func (m *Manager) CheckActionAllowedWithOverride(ctx context.Context, workspaceID string, tier PlanTier, overrideCeiling int) (*UsageResult, error) {
	limits := m.LimitsFor(tier)
	ceiling := limits.HardActionCeiling
	if overrideCeiling > 0 {
		ceiling = overrideCeiling
	}
	return m.incrementWithLimit(
		ctx,
		workspaceID,
		"actions_used_this_period",
		"actions_period_started_at",
		"actions",
		tier,
		limits.MaxActionsPerMonth,
		ceiling,
		limits.SoftWarningThreshold,
	)
}

// CheckAIDraftAllowed is the AI-policy-agent counterpart. AI drafts have no
// overage notion: the cap IS the deny boundary (Sandbox: 0 → always denied;
// Pro: 25/mo → denies at 26; Enterprise: -1 unlimited). The shared
// incrementWithLimit takes a ceiling parameter for the deny check, so we pass
// the cap as both cap (informational) and ceiling (the wall).
//
// Endpoint ships in Phase 6; this meter is wired now so it's a single-line
// plug-in when the endpoint lands.
func (m *Manager) CheckAIDraftAllowed(ctx context.Context, workspaceID string, tier PlanTier) (*UsageResult, error) {
	limits := m.LimitsFor(tier)
	cap := limits.MaxAIPolicyDraftsPerMonth
	// Sandbox has cap=0 (feature gated off entirely) — fail closed without
	// touching the DB.
	if cap == 0 {
		return nil, &PlanLimitError{Limit: "ai_drafts", Tier: tier, Current: 0, Cap: 0}
	}
	return m.incrementWithLimit(
		ctx,
		workspaceID,
		"ai_drafts_used_this_period",
		"ai_drafts_period_started_at",
		"ai_drafts",
		tier,
		cap, // cap (informational only; ai_drafts has no overage)
		cap, // ceiling (the deny boundary) — cap and ceiling coincide
		-1,  // no soft warning for ai_drafts (cap is small, single-digit warnings would be spammy)
	)
}

// incrementWithLimit is the shared atomic UPDATE for both action and ai_drafts
// counters. The deny boundary is the ceiling, not the cap — per pricing spec
// §2.7, Pro between 50k (cap) and 150k (ceiling) is allowed with overage
// metering; only the ceiling forces a hard deny. For non-overage tiers
// (Sandbox), the spec sets cap == ceiling so the boundary coincides. Cap and
// softWarning ride along as informational fields on UsageResult.
//
// Treats ceiling <= 0 as unlimited (Enterprise: ceiling=-1 → no deny ever).
// Returns *PlanLimitError on denial with CeilingHit=true so the handler maps
// it to plan_ceiling_hit (upgrade-to-Enterprise upsell), not plan_limit_exceeded.
func (m *Manager) incrementWithLimit(
	ctx context.Context,
	workspaceID string,
	valueColumn string,
	periodColumn string,
	limitName string,
	tier PlanTier,
	cap int,
	ceiling int,
	softWarning int,
) (*UsageResult, error) {
	// Build SQL dynamically by column name (constants from caller; not user-
	// supplied — no injection risk). Period rollover: if the stored
	// period_started_at predates date_trunc('month', now()) we reset the
	// counter to 1 (this increment is the first in the new period) and
	// advance the period stamp; otherwise increment in place.
	updateSQL := fmt.Sprintf(`
		UPDATE workspaces
		SET
			%[1]s = CASE
				WHEN %[2]s < date_trunc('month', NOW()) THEN 1
				ELSE %[1]s + 1
			END,
			%[2]s = CASE
				WHEN %[2]s < date_trunc('month', NOW()) THEN date_trunc('month', NOW())
				ELSE %[2]s
			END
		WHERE id = $1
		  AND ($2 <= 0 OR (CASE WHEN %[2]s < date_trunc('month', NOW()) THEN 0 ELSE %[1]s END) < $2)
		RETURNING %[1]s
	`, valueColumn, periodColumn)

	var newVal int
	err := m.db.QueryRowContext(ctx, updateSQL, workspaceID, ceiling).Scan(&newVal)
	if err == sql.ErrNoRows {
		// Denied: ceiling triggered. Fetch current value so the error payload
		// tells the SDK exactly where we landed.
		current, fetchErr := m.currentUsage(ctx, workspaceID, valueColumn, periodColumn)
		if fetchErr != nil {
			return nil, fmt.Errorf("plan.CheckActionAllowed: workspace %q lookup failed: %w", workspaceID, fetchErr)
		}
		return nil, &PlanLimitError{
			Limit:      limitName,
			Tier:       tier,
			Current:    current,
			Cap:        ceiling,
			CeilingHit: true,
		}
	}
	if err != nil {
		return nil, fmt.Errorf("plan.CheckActionAllowed: increment failed: %w", err)
	}

	// Soft warning: did this increment cross the threshold going up?
	// prev = newVal - 1 always (after a period rollover, prev=0 and new=1, so
	// new-1=0 still matches).
	prev := newVal - 1
	crossed := softWarning > 0 && prev < softWarning && newVal >= softWarning
	inOverage := cap > 0 && newVal > cap

	return &UsageResult{
		Limit:              limitName,
		NewValue:           newVal,
		Cap:                cap,
		SoftWarningCap:     softWarning,
		CrossedSoftWarning: crossed,
		InOverage:          inOverage,
		ResetAt:            firstOfNextMonthUTC(time.Now()),
	}, nil
}

// QuotaUsage is the read-only sibling of CheckActionAllowed — used by the
// dashboard tier page and admin endpoints. Returns the current value, the
// cap, and the next reset boundary. Does not increment.
func (m *Manager) QuotaUsage(ctx context.Context, workspaceID, dimension string, tier PlanTier) (used, cap int, resetAt time.Time, err error) {
	limits := m.LimitsFor(tier)
	var valueColumn, periodColumn string
	switch dimension {
	case "actions":
		valueColumn, periodColumn = "actions_used_this_period", "actions_period_started_at"
		cap = limits.MaxActionsPerMonth
	case "ai_drafts":
		valueColumn, periodColumn = "ai_drafts_used_this_period", "ai_drafts_period_started_at"
		cap = limits.MaxAIPolicyDraftsPerMonth
	default:
		return 0, 0, time.Time{}, fmt.Errorf("plan.QuotaUsage: unknown dimension %q", dimension)
	}
	current, fetchErr := m.currentUsage(ctx, workspaceID, valueColumn, periodColumn)
	if fetchErr != nil {
		return 0, 0, time.Time{}, fetchErr
	}
	return current, cap, firstOfNextMonthUTC(time.Now()), nil
}

// currentUsage reads the workspace's current value for a counter, honouring
// the period-rollover semantics (returns 0 if the stored period is stale).
func (m *Manager) currentUsage(ctx context.Context, workspaceID, valueColumn, periodColumn string) (int, error) {
	q := fmt.Sprintf(`
		SELECT CASE
			WHEN %[2]s < date_trunc('month', NOW()) THEN 0
			ELSE %[1]s
		END
		FROM workspaces WHERE id = $1
	`, valueColumn, periodColumn)
	var v int
	if err := m.db.QueryRowContext(ctx, q, workspaceID).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// firstOfNextMonthUTC mirrors proxy.NextMonthUTC but returns time.Time so
// plan callers can compare without parsing.
func firstOfNextMonthUTC(now time.Time) time.Time {
	n := now.UTC()
	return time.Date(n.Year(), n.Month()+1, 1, 0, 0, 0, 0, time.UTC)
}
