-- Reverse 000043_agent_flag_block.up.sql.
ALTER TABLE agents
  DROP COLUMN IF EXISTS blocked,
  DROP COLUMN IF EXISTS flag_reason,
  DROP COLUMN IF EXISTS flagged;
