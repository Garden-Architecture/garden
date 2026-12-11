-- Effect authorization is a distinct recorded fact from the plan and effect.
ALTER TABLE operations ADD COLUMN authorization_json JSONB;
