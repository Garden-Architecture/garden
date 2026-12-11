-- After a validator transition, older services that do not identify their
-- validator cannot append operations. The transition is authoritative history.
CREATE FUNCTION garden_guard_validator_transition() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE active_id text;
BEGIN
  EXECUTE format('SELECT change->''payload''->>''to'' FROM %I.operations, jsonb_array_elements(changes_json) AS change WHERE change->>''kind'' = ''ActivateValidator'' ORDER BY seq DESC LIMIT 1', TG_TABLE_SCHEMA)
    INTO active_id;
  IF active_id IS NOT NULL AND NEW.validator_id IS DISTINCT FROM active_id THEN
    RAISE EXCEPTION 'operation validator differs from active validator';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER garden_operation_validator_guard BEFORE INSERT ON operations
FOR EACH ROW EXECUTE FUNCTION garden_guard_validator_transition();
