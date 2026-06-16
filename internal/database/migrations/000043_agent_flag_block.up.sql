-- A2A agent lifecycle: flag + block (Hugo GTM ask, 2026-06-15).
--
-- We don't run customers' agents — they're spawned outside Kernel — so we can't
-- kill a process. But every governed action passes through this proxy, so:
--
--   flagged / flag_reason : a durable annotation. Set automatically when an
--       orchestrator pushes a delegated child past the child's own policy
--       (a2a_scope_violation). Visible in the dashboard; does NOT stop the agent.
--   blocked : authorization revocation. A blocked agent is denied at the proxy
--       gate — it can keep running externally but cannot get a token/decision
--       through Kernel. This is the enforcement we CAN guarantee; an optional
--       customer-side kill-switch webhook is a separate Layer-2 follow-up.

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS flagged     BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS flag_reason TEXT,
  ADD COLUMN IF NOT EXISTS blocked     BOOLEAN NOT NULL DEFAULT false;
