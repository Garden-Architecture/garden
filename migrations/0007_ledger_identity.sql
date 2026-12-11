-- A Ledger's authority and required validator are fixed at provisioning.
-- This table does not replace database privilege isolation.
CREATE TABLE garden_ledger_identity (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  tenant_id text NOT NULL CHECK (tenant_id <> ''),
  ledger_id text NOT NULL CHECK (ledger_id <> ''),
  validator_id text NOT NULL CHECK (validator_id <> '')
);
CREATE FUNCTION garden_reject_identity_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'ledger identity is immutable'; END;
$$;
CREATE TRIGGER garden_identity_immutable BEFORE UPDATE OR DELETE ON garden_ledger_identity
FOR EACH ROW EXECUTE FUNCTION garden_reject_identity_change();
