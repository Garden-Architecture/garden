-- One genesis per isolated Ledger authority; no credential or secret is stored.
CREATE TABLE garden_genesis (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  tenant_id text NOT NULL,
  ledger_id text NOT NULL,
  owner_id text NOT NULL,
  genesis_operation_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
