-- Pending approvals carry the originating policy's regulatory anchors so
-- when the approval is finalized (manual via dashboard OR Slack callback),
-- the resulting audit row carries the same anchors as the upstream
-- escalation event. Without this, Slack-approved audit entries would lack
-- the regulatory_anchor field that W1.11 added everywhere else.
--
-- PSE ask in 2026-05-26 cross-cutting note: "Slack-approval audit entries
-- get anchors too: when the Slack reviewer approves/rejects via the
-- callback, the audit row should carry the policy's regulatory_anchor —
-- easy if your pending_approvals lookup also pulls the policy_id and you
-- fetch pol.RegulatoryRefs at finalize time."
--
-- Approach taken: persist the anchor array directly on pending_approvals
-- at CreatePending time, rather than adding policy_id + a JOIN at finalize
-- time. Two reasons:
--   1. Agents have multiple attached policies; the specific policy that
--      produced REQUIRE_HUMAN isn't currently recorded anywhere on the
--      request. Adding policy_id would require threading it through the
--      engine evaluation result first.
--   2. The anchors are immutable once captured. Pinning them at
--      escalation time avoids the subtle bug where a policy's
--      regulatory_refs change between escalation and finalize (rare but
--      real for long-lived pending approvals).
--
-- Same TEXT[] + DEFAULT '{}' shape as policies.regulatory_refs (000025)
-- and audit_events.regulatory_anchor (000025) so the lib/pq read/write
-- patterns are identical.

ALTER TABLE pending_approvals
  ADD COLUMN IF NOT EXISTS regulatory_anchor TEXT[] NOT NULL DEFAULT '{}';
