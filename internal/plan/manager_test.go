package plan

import (
	"testing"
)

// NormalizeTier and LimitsFor are migration linchpins per AGENT_BRIEFING.md —
// silent breakage means every plan check returns the wrong tier. Any rename
// of a legacy tier or change to a canonical tier name must update these tests
// in the same PR. Pinned numbers come from pricing spec §2.2 — if the spec
// moves, move them here together.

func TestNormalizeTier(t *testing.T) {
	tests := []struct {
		name     string
		input    PlanTier
		expected PlanTier
	}{
		{"Seed maps to Sandbox", TierSeed, TierSandbox},
		{"Scale maps to Pro", TierScale, TierPro},
		{"Sandbox stays Sandbox", TierSandbox, TierSandbox},
		{"Pro stays Pro", TierPro, TierPro},
		{"Enterprise stays Enterprise", TierEnterprise, TierEnterprise},
		{"Unknown passes through", PlanTier("Unknown"), PlanTier("Unknown")},
		{"Empty string passes through", PlanTier(""), PlanTier("")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeTier(tt.input)
			if got != tt.expected {
				t.Errorf("NormalizeTier(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestGetLimits_NormalizesLegacyTiers(t *testing.T) {
	m := NewManager(nil)

	limits, err := m.GetLimits(TierSeed)
	if err != nil {
		t.Fatalf("GetLimits(TierSeed) returned error: %v", err)
	}
	if limits.Name != "Sandbox" {
		t.Errorf("GetLimits(TierSeed).Name = %q, want %q", limits.Name, "Sandbox")
	}

	limits, err = m.GetLimits(TierScale)
	if err != nil {
		t.Fatalf("GetLimits(TierScale) returned error: %v", err)
	}
	if limits.Name != "Pro" {
		t.Errorf("GetLimits(TierScale).Name = %q, want %q", limits.Name, "Pro")
	}
}

func TestGetLimits_UnknownTierReturnsError(t *testing.T) {
	m := NewManager(nil)
	if _, err := m.GetLimits(PlanTier("garbage")); err == nil {
		t.Error("GetLimits(garbage) returned nil error; expected error so callers can distinguish unknown tier from a valid tier with zero limits")
	}
}

func TestLimitsFor_KnownTiers(t *testing.T) {
	m := NewManager(nil)

	cases := []struct {
		tier                  PlanTier
		wantName              string
		wantMaxAgents         int
		wantActions           int
		wantSoftWarning       int
		wantCeiling           int
		wantEncryption        bool
		wantTamperEvident     bool
		wantBYOK              bool
		wantSSO               bool
		wantBlueprintAccess   string
		wantAllowedKindsCount int
	}{
		{TierSandbox, "Sandbox", 5, 5_000, 4_000, 5_000, true, false, false, false, "preview", 1},
		{TierPro, "Pro", 25, 50_000, 100_000, 150_000, true, true, false, false, "full", 2},
		{TierEnterprise, "Enterprise", 0, 0, -1, -1, true, true, true, true, "full-custom", 2},
	}

	for _, c := range cases {
		l := m.LimitsFor(c.tier)
		if l.Name != c.wantName {
			t.Errorf("%s: Name=%q want %q", c.tier, l.Name, c.wantName)
		}
		if l.MaxAgents != c.wantMaxAgents {
			t.Errorf("%s: MaxAgents=%d want %d", c.tier, l.MaxAgents, c.wantMaxAgents)
		}
		if l.MaxActionsPerMonth != c.wantActions {
			t.Errorf("%s: MaxActionsPerMonth=%d want %d", c.tier, l.MaxActionsPerMonth, c.wantActions)
		}
		if l.SoftWarningThreshold != c.wantSoftWarning {
			t.Errorf("%s: SoftWarningThreshold=%d want %d", c.tier, l.SoftWarningThreshold, c.wantSoftWarning)
		}
		if l.HardActionCeiling != c.wantCeiling {
			t.Errorf("%s: HardActionCeiling=%d want %d", c.tier, l.HardActionCeiling, c.wantCeiling)
		}
		if l.EncryptionEnabled != c.wantEncryption {
			t.Errorf("%s: EncryptionEnabled=%v want %v", c.tier, l.EncryptionEnabled, c.wantEncryption)
		}
		if l.TamperEvidentLogs != c.wantTamperEvident {
			t.Errorf("%s: TamperEvidentLogs=%v want %v", c.tier, l.TamperEvidentLogs, c.wantTamperEvident)
		}
		if l.BYOKEncryption != c.wantBYOK {
			t.Errorf("%s: BYOKEncryption=%v want %v", c.tier, l.BYOKEncryption, c.wantBYOK)
		}
		if l.SSO != c.wantSSO {
			t.Errorf("%s: SSO=%v want %v", c.tier, l.SSO, c.wantSSO)
		}
		if l.BlueprintLibraryAccess != c.wantBlueprintAccess {
			t.Errorf("%s: BlueprintLibraryAccess=%q want %q", c.tier, l.BlueprintLibraryAccess, c.wantBlueprintAccess)
		}
		if len(l.AllowedWorkspaceKinds) != c.wantAllowedKindsCount {
			t.Errorf("%s: AllowedWorkspaceKinds len=%d want %d", c.tier, len(l.AllowedWorkspaceKinds), c.wantAllowedKindsCount)
		}
	}
}

func TestLimitsFor_UnknownTierFailsClosedToSandbox(t *testing.T) {
	m := NewManager(nil)
	got := m.LimitsFor(PlanTier("garbage"))
	want := Tiers[TierSandbox]
	if got.Name != want.Name {
		t.Errorf("unknown tier: Name=%q want %q (sandbox fail-closed)", got.Name, want.Name)
	}
	if got.MaxAgents != want.MaxAgents {
		t.Errorf("unknown tier: MaxAgents=%d want %d", got.MaxAgents, want.MaxAgents)
	}
	if got.HardActionCeiling != want.HardActionCeiling {
		t.Errorf("unknown tier: HardActionCeiling=%d want %d", got.HardActionCeiling, want.HardActionCeiling)
	}
}

func TestLimitsFor_LegacyTiersNormalize(t *testing.T) {
	m := NewManager(nil)
	if got := m.LimitsFor(TierSeed); got.Name != "Sandbox" {
		t.Errorf("TierSeed: Name=%q want Sandbox", got.Name)
	}
	if got := m.LimitsFor(TierScale); got.Name != "Pro" {
		t.Errorf("TierScale: Name=%q want Pro", got.Name)
	}
}

func TestCheckAgentLimit(t *testing.T) {
	m := NewManager(nil)

	// Sandbox per spec §2.2: 5 agents
	if err := m.CheckAgentLimit(4, TierSandbox); err != nil {
		t.Errorf("4 agents on Sandbox should pass, got: %v", err)
	}
	if err := m.CheckAgentLimit(5, TierSandbox); err == nil {
		t.Error("5 agents on Sandbox should fail (at limit)")
	}

	// Enterprise is unlimited (0 = no limit)
	if err := m.CheckAgentLimit(1000, TierEnterprise); err != nil {
		t.Errorf("Enterprise agent limit should be unlimited, got: %v", err)
	}
}

func TestCheckActionLimit(t *testing.T) {
	m := NewManager(nil)

	// Sandbox per spec §2.2: 5,000 actions/month (up from 1,000 in original draft)
	if err := m.CheckActionLimit(4_999, TierSandbox); err != nil {
		t.Errorf("4999 actions on Sandbox should pass, got: %v", err)
	}
	if err := m.CheckActionLimit(5_000, TierSandbox); err == nil {
		t.Error("5000 actions on Sandbox should fail (at limit)")
	}

	if err := m.CheckActionLimit(49_999, TierPro); err != nil {
		t.Errorf("49999 actions on Pro should pass, got: %v", err)
	}
	if err := m.CheckActionLimit(50_000, TierPro); err == nil {
		t.Error("50000 actions on Pro should fail (at limit)")
	}
}

func TestIsEncryptionAllowed_AllTiers(t *testing.T) {
	m := NewManager(nil)
	// Pricing spec §1.2 change 1: Sandbox now allows encryption (same wire
	// format as Pro/Enterprise). Regression guard against accidental revert.
	cases := map[PlanTier]bool{
		TierSandbox:    true,
		TierPro:        true,
		TierEnterprise: true,
		TierSeed:       true, // legacy alias of Sandbox
		TierScale:      true, // legacy alias of Pro
	}
	for tier, want := range cases {
		if got := m.IsEncryptionAllowed(tier); got != want {
			t.Errorf("IsEncryptionAllowed(%q) = %v, want %v", tier, got, want)
		}
	}
}

func TestIsControlGroupUnlocked(t *testing.T) {
	m := NewManager(nil)

	// Sandbox: quota + circuit_breaker only, no budget
	if !m.IsControlGroupUnlocked("quota", TierSandbox) {
		t.Error("Sandbox should unlock quota")
	}
	if !m.IsControlGroupUnlocked("circuit_breaker", TierSandbox) {
		t.Error("Sandbox should unlock circuit_breaker")
	}
	if m.IsControlGroupUnlocked("budget", TierSandbox) {
		t.Error("Sandbox should NOT unlock budget")
	}

	// Pro: all three
	if !m.IsControlGroupUnlocked("budget", TierPro) {
		t.Error("Pro should unlock budget")
	}
}

func TestAllows_FeatureGates(t *testing.T) {
	m := NewManager(nil)

	cases := []struct {
		tier         PlanTier
		feature      string
		wantAllowed  bool
		wantRequired PlanTier
	}{
		// Encryption: Sandbox+ per spec §1.2 change 1.
		{TierSandbox, FeatureEncryption, true, ""},
		{TierPro, FeatureEncryption, true, ""},
		{TierEnterprise, FeatureEncryption, true, ""},
		// Tamper-evident: Pro+.
		{TierSandbox, FeatureTamperEvidentLogs, false, TierPro},
		{TierPro, FeatureTamperEvidentLogs, true, ""},
		{TierEnterprise, FeatureTamperEvidentLogs, true, ""},
		// Budget caps: Pro+.
		{TierSandbox, FeatureBudgetCaps, false, TierPro},
		{TierPro, FeatureBudgetCaps, true, ""},
		// BYOK: Enterprise only.
		{TierSandbox, FeatureBYOK, false, TierEnterprise},
		{TierPro, FeatureBYOK, false, TierEnterprise},
		{TierEnterprise, FeatureBYOK, true, ""},
		// SSO: Enterprise only.
		{TierSandbox, FeatureSSO, false, TierEnterprise},
		{TierPro, FeatureSSO, false, TierEnterprise},
		{TierEnterprise, FeatureSSO, true, ""},
		// SOC2 report: Enterprise only.
		{TierPro, FeatureSOC2Report, false, TierEnterprise},
		{TierEnterprise, FeatureSOC2Report, true, ""},
		// Custom scanners: Enterprise only.
		{TierPro, FeatureCustomScanners, false, TierEnterprise},
		// On-prem: Enterprise only.
		{TierPro, FeatureOnPrem, false, TierEnterprise},
	}
	for _, c := range cases {
		allowed, required := m.Allows(c.tier, c.feature)
		if allowed != c.wantAllowed {
			t.Errorf("Allows(%s, %s) allowed=%v, want %v", c.tier, c.feature, allowed, c.wantAllowed)
		}
		if required != c.wantRequired {
			t.Errorf("Allows(%s, %s) required=%q, want %q", c.tier, c.feature, required, c.wantRequired)
		}
	}
}

func TestAllows_UnknownFeatureFailsClosed(t *testing.T) {
	m := NewManager(nil)
	allowed, required := m.Allows(TierEnterprise, "made_up_feature")
	if allowed {
		t.Error("unknown features must fail closed even on Enterprise")
	}
	if required != TierEnterprise {
		t.Errorf("unknown feature: required=%q, want %q (most restrictive)", required, TierEnterprise)
	}
}

func TestPlanLimitError_FormatVariesByCeilingHit(t *testing.T) {
	cap := &PlanLimitError{Limit: "actions", Tier: TierPro, Current: 50000, Cap: 50000, CeilingHit: false}
	ceiling := &PlanLimitError{Limit: "actions", Tier: TierPro, Current: 150000, Cap: 150000, CeilingHit: true}

	if cap.Error() == ceiling.Error() {
		t.Error("cap-hit and ceiling-hit errors must format differently — sales reads these as upsell signals")
	}
	if pe, ok := IsPlanLimit(cap); !ok || pe.Limit != "actions" {
		t.Error("IsPlanLimit failed to extract typed error")
	}
	if _, ok := IsPlanLimit(nil); ok {
		t.Error("IsPlanLimit(nil) should be false")
	}
}
