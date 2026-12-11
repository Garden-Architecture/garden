-- A bound Ledger requires its initial validator even before any transition.
-- This prevents an older writer from appending unlabelled operations after the
-- schema is upgraded but before the replacement service is promoted.
CREATE OR REPLACE FUNCTION garden_guard_validator_transition() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE active_id text;
BEGIN
  EXECUTE format('SELECT change->''payload''->>''to'' FROM %I.operations, jsonb_array_elements(changes_json) AS change WHERE change->>''kind'' = ''ActivateValidator'' ORDER BY seq DESC LIMIT 1', TG_TABLE_SCHEMA) INTO active_id;
  IF active_id IS NULL THEN
    EXECUTE format('SELECT validator_id FROM %I.garden_ledger_identity WHERE singleton', TG_TABLE_SCHEMA) INTO active_id;
  END IF;
  IF active_id IS NOT NULL AND NEW.validator_id IS DISTINCT FROM active_id THEN
    RAISE EXCEPTION 'operation validator differs from active validator';
  END IF;
  RETURN NEW;
END;
$$;
