-- W1.10 mandatory guardrails — "cannot be configured away".
--
-- The homepage feature card says scanners run on every action, always. The
-- 2026-05-22 pre-flight lesson surfaced that scanners are gated by
-- `pol.GuardrailID != ""`: a policy without an attached guardrail silently
-- skips Layer 1. That makes the homepage claim false. This migration closes
-- the gap on the data side.
--
-- For every existing customer, insert a default guardrail row with all 5
-- canonical scanners enabled (PII / Secrets / Injection / CodeGuard /
-- Exfiltration). The row id is deterministic: `kernel_default_<customer_id>`.
-- New customers get one auto-created by `customer.Store.CreateCustomer` (same
-- transaction as the workspace bootstrap), so this backfill runs once and
-- the auto-create handles steady state.
--
-- Per pricing-spec §1.2 + master-roadmap §2 W1.10: the default cannot be
-- removed; explicit customer-defined guardrails layer ON TOP via the UNION
-- semantics in the proxy's Layer 1 evaluator (handler_agent_action.go). This
-- migration is the substrate; the application-side wiring closes the loop.

INSERT INTO guardrails (id, name, customer_id, settings)
SELECT
  'kernel_default_' || c.id,
  'Kernel Default Scanners',
  c.id,
  '{
    "pii":          {"enabled": true, "sensitivity": "", "block_patterns": []},
    "secrets":      {"enabled": true, "entropy_threshold": 0},
    "injection":    {"enabled": true, "threat_levels": []},
    "code_guard":   {"enabled": true, "block_exec": true},
    "exfiltration": {"enabled": true, "allowed_domains": []}
  }'::jsonb
FROM customers c
WHERE NOT EXISTS (
  SELECT 1 FROM guardrails g
  WHERE g.customer_id = c.id AND g.id = 'kernel_default_' || c.id
);
