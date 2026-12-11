-- Future operations record the validator actually used. Historical NULL is unknown.
ALTER TABLE operations ADD COLUMN validator_id text CHECK (validator_id IS NULL OR validator_id <> '');
