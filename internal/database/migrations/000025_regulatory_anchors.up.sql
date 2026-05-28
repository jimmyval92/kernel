-- W1.11 regulatory_anchor schema foundation.
--
-- Homepage says "Mapped to the regulation, article by article"; the
-- /compliance audit example shows a `regulatory_anchor` field on every
-- entry. This migration adds the columns + the GIN index that makes the
-- compliance UX queryable; the regulator-format exports (W2.2-W2.5) all
-- depend on this schema being in place.
--
-- Pattern (set semantics, not single-value):
--   - `policies.regulatory_refs TEXT[]` — what regulatory anchors this policy
--     claims to enforce. Set at policy save; e.g. ['fca:psd2', 'aiuc-1:b'].
--   - `audit_events.regulatory_anchor TEXT[]` — copied from the policy at
--     verdict time so each audit row inherits the anchors. BLOCKED events
--     also need to inherit them (W1.11 test plan W-2) — handler wiring
--     covers that path.
--
-- GIN index makes `WHERE regulatory_anchor && ARRAY['eu-ai-act:art-14']`
-- O(log N) for the OR-semantics endpoint (`GET /api/audit?regulatory_anchor=…`
-- repeated) we'll add in handler_audit. The query operator `&&` is array
-- overlap (set intersection non-empty); that's exactly OR semantics for the
-- repeated query param.
--
-- The canonical regulatory-anchor slugs live at
-- kernel-docs/marketing/regulatory-identifiers.md (CPO authors). Examples:
-- `eu-ai-act:art-12`, `dora:art-17`, `fca:consumer-duty:6.2`, `gdpr:art-32`,
-- `aiuc-1:a` (Data & Privacy), `pci-dss:req-7`, etc.

ALTER TABLE policies     ADD COLUMN IF NOT EXISTS regulatory_refs   TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS regulatory_anchor TEXT[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_audit_events_regulatory_anchor
    ON audit_events USING GIN (regulatory_anchor);
