-- Monthly usage counters on workspaces.
--
-- Pricing spec §2.5 Option A: counter columns on the workspaces table itself
-- (vs. a separate counters table). Picked Option A because we currently have
-- exactly two metered dimensions; we'll switch to a counters table when a
-- third one appears.
--
-- Reset semantics live in the application (plan.Manager.IncrementUsage): on
-- every increment, if actions_period_started_at < date_trunc('month', now())
-- we reset to 0 and bump the period in the same UPDATE. No background cron.
-- These columns aren't wired to any enforcement path in this PR — they ship
-- now so PR2 can land the limit-check logic without a schema migration.

ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS actions_used_this_period    INTEGER     NOT NULL DEFAULT 0;
ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS actions_period_started_at   TIMESTAMPTZ NOT NULL DEFAULT date_trunc('month', now());
ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS ai_drafts_used_this_period  INTEGER     NOT NULL DEFAULT 0;
ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS ai_drafts_period_started_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('month', now());
