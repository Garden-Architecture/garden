-- Existing genesis records have no delegated authority until explicitly migrated.
ALTER TABLE garden_genesis ADD COLUMN authority_until timestamptz;
