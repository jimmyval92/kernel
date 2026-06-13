package proxy

// A2A delegation chain (demo-grade) — W4.2.
// kernel-docs/engineering/specs/a2a-delegation-chain-demo-v1.md §1.2.
//
// When a delegated (child) action carries X-Kernel-Parent-Decision-Id, Kernel
// records the full delegation chain in the signed audit log: the child row gets
// parent_audit_id + parent_agent_id + delegation_depth, and its regulatory
// anchors are the UNION of the parent's and the child policy's. This is the
// EVIDENCE layer only — demo-grade deliberately does NOT intersect the child's
// allowed scope with the parent's delegated authority (that's Sprint 06+).

import (
	"net/http"
	"strings"

	"github.com/onkernel/kernel/internal/audit"
)

// a2aMaxDelegationDepth bounds DoS/loop risk before topology detection exists.
const a2aMaxDelegationDepth = 10

// delegationContext is the parent linkage to stamp on a delegated child row.
type delegationContext struct {
	ParentAuditID string
	ParentAgentID string
	Depth         int      // child depth = parent.DelegationDepth + 1
	ParentAnchors []string // UNION'd into the child's regulatory_anchor
}

// delegationReject describes a rejected delegation. The caller-facing Msg/Status
// is IDENTICAL for not-found and cross-tenant (no existence fingerprinting —
// lessons.md #53); only the internal audit Event distinguishes them.
type delegationReject struct {
	Status int
	Event  audit.Event
	Msg    string
	Tags   []string
}

// resolveDelegation reads X-Kernel-Parent-Decision-Id. Returns (nil, nil) when
// absent — single-agent flow unchanged. When present it looks up the parent,
// enforces same-tenant + the depth cap, and returns the linkage to stamp on the
// child row. Transport-agnostic: the caller renders the reject (status + audit).
func (h *ProxyHandler) resolveDelegation(r *http.Request, customerID string) (*delegationContext, *delegationReject) {
	parentID := strings.TrimSpace(r.Header.Get("X-Kernel-Parent-Decision-Id"))
	if parentID == "" {
		return nil, nil
	}
	if h.AuditStore == nil {
		return nil, &delegationReject{Status: http.StatusNotFound, Event: audit.EventA2AParentNotFound, Msg: "parent decision not found"}
	}
	parent, found := h.AuditStore.GetByID(parentID)
	if !found {
		return nil, &delegationReject{Status: http.StatusNotFound, Event: audit.EventA2AParentNotFound, Msg: "parent decision not found"}
	}
	if parent.CustomerID != customerID {
		// Wrong tenant — identical caller-facing response as not-found; only the
		// internal audit event flags the cross-tenant attempt.
		return nil, &delegationReject{Status: http.StatusNotFound, Event: audit.EventCrossTenantRejected, Msg: "parent decision not found", Tags: []string{"cross_tenant"}}
	}
	if parent.DelegationDepth >= a2aMaxDelegationDepth {
		return nil, &delegationReject{Status: http.StatusBadRequest, Event: audit.EventA2ADepthExceeded, Msg: "delegation depth exceeded"}
	}
	// TODO: a2a-production — demo-grade A2A intentionally does NOT intersect the
	// child's allowed scope with the parent's delegated authority. When
	// production A2A is scoped (Sprint 06+), compute effective_scope =
	// child_policy.allowed ∩ parent.delegated_authority and deny actions outside
	// it. See a2a-delegation-chain-demo-v1.md §2. No scope intersection here.
	return &delegationContext{
		ParentAuditID: parent.ID,
		ParentAgentID: parent.AgentID,
		Depth:         parent.DelegationDepth + 1,
		ParentAnchors: parent.RegulatoryAnchor,
	}, nil
}

// stamp writes the parent linkage (parent_audit_id + parent_agent_id +
// delegation_depth) onto a verdict audit row. Nil-safe: a no-op when there is no
// delegation context, so callers can write `del.stamp(&entry)` unconditionally.
// Anchors are unioned separately into policyAnchors, not here.
func (d *delegationContext) stamp(e *audit.AuditEntry) {
	if d == nil {
		return
	}
	e.ParentAuditID = d.ParentAuditID
	e.ParentAgentID = d.ParentAgentID
	e.DelegationDepth = d.Depth
}

// unionAnchors merges parent + child regulatory anchors, de-duplicated, order-
// stable (parent first). Makes the delegation chain demonstrably annotated
// end-to-end — the central A2A sales claim.
func unionAnchors(parent, child []string) []string {
	seen := make(map[string]struct{}, len(parent)+len(child))
	out := make([]string, 0, len(parent)+len(child))
	for _, group := range [][]string{parent, child} {
		for _, a := range group {
			if a == "" {
				continue
			}
			if _, ok := seen[a]; ok {
				continue
			}
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}
