-- Existing historical rows have unknown recorded time; do not invent it from occurred_at.
ALTER TABLE operations ADD COLUMN recorded_at timestamptz;
ALTER TABLE operations ALTER COLUMN recorded_at SET DEFAULT clock_timestamp();
CREATE INDEX idx_operations_recorded_at ON operations(recorded_at, seq);
CREATE FUNCTION reject_operation_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'authoritative operations are append-only';
END $$;
CREATE TRIGGER operations_immutable BEFORE UPDATE OR DELETE ON operations
FOR EACH ROW EXECUTE FUNCTION reject_operation_mutation();
