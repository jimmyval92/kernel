-- Feature 3 (ADR-0004) — per-action context on audit events.
--
-- Stores the structured, audit-safe snapshot of an action's business fields
-- (built by internal/actioncontext): amounts, beneficiaries, redacted IBANs,
-- truncated SQL, etc. Lets the Log Inspector and compliance export render
-- "wired $5,000 to Demo Vendor (IBAN GB29••••6819)" instead of a raw params
-- dump.
--
-- Nullable: legacy rows, system events, and unregistered actions carry no
-- context. Like audit_events.rationale (000029) this is a DERIVED field —
-- deliberately NOT part of the tamper-evident hash chain (chain.go's canonical
-- allowlist), so a NULL→value backfill or schema tweak never invalidates a
-- signed chain.

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS context JSONB;
