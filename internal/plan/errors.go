package plan

import "fmt"

// PlanLimitError is returned by CheckActionAllowed / CheckAIDraftAllowed when
// the workspace is at or above a quota. Callers in handlers translate it to
// the wire-format envelope via internal/proxy/errors.go (WritePlanLimitExceeded
// or WritePlanCeilingHit). The distinction matters: CeilingHit → 402 with the
// `plan_ceiling_hit` code (upgrade-to-Enterprise signal); otherwise → 402 with
// `plan_limit_exceeded` (upgrade-to-Pro signal).
type PlanLimitError struct {
	Limit      string   // "actions" | "ai_drafts"
	Tier       PlanTier // tier the workspace's customer is on
	Current    int      // counter value at the moment of denial
	Cap        int      // the quota that was hit
	CeilingHit bool     // true if the hard ceiling triggered (vs the monthly cap)
}

func (e *PlanLimitError) Error() string {
	if e.CeilingHit {
		return fmt.Sprintf("plan ceiling hit for %s on %s tier (%d/%d)", e.Limit, e.Tier, e.Current, e.Cap)
	}
	return fmt.Sprintf("plan limit exceeded for %s on %s tier (%d/%d)", e.Limit, e.Tier, e.Current, e.Cap)
}

// IsPlanLimit returns true if err is a *PlanLimitError. Convenience wrapper
// so handlers don't have to import the type just to do type-assertion.
func IsPlanLimit(err error) (*PlanLimitError, bool) {
	if err == nil {
		return nil, false
	}
	pe, ok := err.(*PlanLimitError)
	return pe, ok
}
