-- Spine — structured Decision Rationale on audit events (ADR-0002).
--
-- Hugo's first-customer feedback: the free-text "Decision Rationale" string
-- was generic and repeated across every kind of block, so a CISO couldn't
-- tell a prompt injection from a secret leak. The fix is to persist a
-- structured `governance.Rationale` object (control ID, layer, matched field,
-- remediation, OWASP, EU AI Act) alongside each event and render it precisely
-- in the Log Inspector.
--
-- Nullable: legacy rows and events that don't carry a rationale (clean ALLOW,
-- system events) leave it NULL. This is a DERIVED field — it is deliberately
-- NOT part of the audit hash chain (see internal/audit/chain.go +
-- ADR-0002). Only the existing chained columns participate in the hash.
--
-- Scope of the wiring that lands with this migration: the Layer-1 scanner
-- block path only. Intent / policy / default_deny / control / allow paths
-- attach their rationale in a later session.

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS rationale JSONB;
