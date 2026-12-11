BEGIN;

ALTER TABLE plans
  ADD COLUMN IF NOT EXISTS command_id TEXT,
  ADD COLUMN IF NOT EXISTS command_type TEXT,
  ADD COLUMN IF NOT EXISTS command_meta_json JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE operations
  ADD COLUMN IF NOT EXISTS command_id TEXT,
  ADD COLUMN IF NOT EXISTS command_type TEXT,
  ADD COLUMN IF NOT EXISTS command_meta_json JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_operations_command_id
  ON operations(command_id)
  WHERE command_id IS NOT NULL;

COMMIT;
