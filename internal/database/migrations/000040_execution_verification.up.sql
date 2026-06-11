-- Execution verification (GOV-V-01) — Sprint 04.
-- Implements kernel-docs/engineering/specs/execution-verification-v1.md §1.2.1.
--
-- MIGRATION NUMBER NOTE (PSE call, 2026-06-11): the tree jumps 000035 -> 000037.
-- The 000036 gap is intentional and STAYS gapped. Per tasks/lessons.md #51, a
-- never-merged 000036 was applied to some dev DBs then renumbered; backfilling a
-- no-op 000036 now would make golang-migrate try to apply "version 36" on those
-- DBs and error ("no migration found for version 36" / dirty state). Non-
-- contiguous versions are harmless to forward migration. Documented, not
-- backfilled.

-- (a) audit_events — execution-verification columns.
--
-- approved_fingerprint : SHA-256 over the canonical material params, computed at
--   ALLOW time (BYTEA). NULL for pre-v1 rows — correct, they predate
--   verification and simply do not reconcile.
-- fingerprint_inputs   : the canonical-JSON bytes the egress reconciler re-hashes
--   with the same canonicalisation to produce the executed fingerprint.
-- parent_audit_id      : links a reconciliation row (event='execution_reconciled')
--   to its originating decision. Typed VARCHAR(50) to match audit_events.id —
--   the spec's `UUID` is wrong; audit_events.id is VARCHAR(50). Included in
--   CanonicalEntryJSON with omitempty (PSE + Jimmy, 2026-06-11) so the parent
--   linkage is tamper-evident: relinking a signed reconciliation row onto a
--   different decision breaks the chain hash. omitempty keeps every pre-v1 row's
--   canonical form byte-identical, so existing chains verify unchanged.
ALTER TABLE audit_events
  ADD COLUMN IF NOT EXISTS approved_fingerprint BYTEA,
  ADD COLUMN IF NOT EXISTS fingerprint_inputs   JSONB,
  ADD COLUMN IF NOT EXISTS parent_audit_id      VARCHAR(50) REFERENCES audit_events(id);

-- Hot-path partial index: only reconciliation rows carry a non-NULL parent.
CREATE INDEX IF NOT EXISTS idx_audit_events_parent_audit_id
  ON audit_events (parent_audit_id)
  WHERE parent_audit_id IS NOT NULL;

-- Reconciliation lookup: decisions that carry an approved fingerprint.
CREATE INDEX IF NOT EXISTS idx_audit_events_approved_fingerprint
  ON audit_events (id)
  WHERE approved_fingerprint IS NOT NULL;

-- (b) customers — Pro add-on / Enterprise-bundled feature gate.
-- Mirrors the encryption / TamperEvidentLogs plan-flag pattern. Pro defaults
-- false (admin override POST /api/admin/customers/{id}/exec-verify flips it per
-- add-on contract); Enterprise backfilled true. Read per-request, not cached,
-- so the admin override takes effect within the session (spec §2 + PSE
-- decisions §1.2 item 4).
ALTER TABLE customers
  ADD COLUMN IF NOT EXISTS execution_verification_enabled BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE customers
  SET execution_verification_enabled = TRUE
  WHERE plan_tier = 'Enterprise';
