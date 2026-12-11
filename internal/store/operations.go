// Modified from the Content Ledger source; see docs/provenance/content-ledger.md.

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
)

// AppendOperation appends an operation to the operations log
func (t *PostgresTx) AppendOperation(ctx context.Context, op *domain.Operation) error {
	capabilitiesJSON, err := json.Marshal(op.Capabilities)
	if err != nil {
		return fmt.Errorf("failed to marshal capabilities: %w", err)
	}

	changesJSON, err := json.Marshal(op.Changes)
	if err != nil {
		return fmt.Errorf("failed to marshal changes: %w", err)
	}
	var authorizationJSON interface{}
	if op.Authorization != nil {
		b, e := json.Marshal(op.Authorization)
		if e != nil {
			return e
		}
		authorizationJSON = b
	}
	commandMetaJSON, err := encodeCommandAttributes(op.Command.Attributes)
	if err != nil {
		return fmt.Errorf("failed to marshal command metadata: %w", err)
	}

	err = t.tx.QueryRowContext(ctx,
		`INSERT INTO operations (seq, op_id, occurred_at, actor_id, capabilities, plan_id, plan_hash, class, changes_json, command_id, command_type, command_meta_json, authorization_json, validator_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING recorded_at`,
		op.Seq, op.ID, op.OccurredAt, op.ActorID, capabilitiesJSON, op.PlanID, op.PlanHash, op.Class, changesJSON, nullableString(op.Command.ID), nullableString(op.Command.Type), commandMetaJSON, authorizationJSON, nullableString(op.ValidatorID),
	).Scan(&op.RecordedAt)
	if err != nil {
		return fmt.Errorf("failed to insert operation: %w", err)
	}
	return nil
}

// GetOperation retrieves an operation by sequence number
func (t *PostgresTx) GetOperation(ctx context.Context, seq int64) (*domain.Operation, error) {
	var op domain.Operation
	var occurredAt time.Time
	var recordedAt sql.NullTime
	var capabilitiesJSON []byte
	var changesJSON, commandMetaJSON, authorizationJSON []byte
	var commandID, commandType, validatorID sql.NullString

	err := t.tx.QueryRowContext(ctx,
		`SELECT seq, op_id, occurred_at, recorded_at, actor_id, capabilities, plan_id, plan_hash, class, changes_json, command_id, command_type, command_meta_json, authorization_json, validator_id
		 FROM operations WHERE seq = $1`,
		seq,
	).Scan(&op.Seq, &op.ID, &occurredAt, &recordedAt, &op.ActorID, &capabilitiesJSON, &op.PlanID, &op.PlanHash, &op.Class, &changesJSON, &commandID, &commandType, &commandMetaJSON, &authorizationJSON, &validatorID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("operation not found: %w", err)
		}
		return nil, fmt.Errorf("failed to get operation: %w", err)
	}

	op.OccurredAt = occurredAt
	if recordedAt.Valid {
		op.RecordedAt = recordedAt.Time
	}

	if err := json.Unmarshal(capabilitiesJSON, &op.Capabilities); err != nil {
		return nil, fmt.Errorf("failed to unmarshal capabilities: %w", err)
	}

	if err := json.Unmarshal(changesJSON, &op.Changes); err != nil {
		return nil, fmt.Errorf("failed to unmarshal changes: %w", err)
	}
	decodeCommandMetadata(&op.Command, commandID, commandType, commandMetaJSON)
	if validatorID.Valid {
		op.ValidatorID = validatorID.String
	}
	if len(authorizationJSON) > 0 {
		var evidence domain.AuthorizationEvidence
		if err := json.Unmarshal(authorizationJSON, &evidence); err != nil {
			return nil, fmt.Errorf("invalid authorization evidence: %w", err)
		}
		op.Authorization = &evidence
	}

	return &op, nil
}

// GetOperationsForTarget retrieves operations for a target (node ID or namespace ID)
func (t *PostgresTx) GetOperationsForTarget(ctx context.Context, target string, limit int, beforeSeq int64) ([]domain.Operation, error) {
	if limit <= 0 {
		limit = 100
	}

	// Query operations that affect the target
	// This is a simplified version - in a real implementation, we'd need to parse changes_json
	// to find operations that reference the target
	rows, err := t.tx.QueryContext(ctx,
		`SELECT seq, op_id, occurred_at, recorded_at, actor_id, capabilities, plan_id, plan_hash, class, changes_json, command_id, command_type, command_meta_json, authorization_json, validator_id
		 FROM operations
		 WHERE changes_json::text LIKE '%' || $1 || '%'
		   AND ($3 <= 0 OR seq < $3)
		 ORDER BY seq DESC
		 LIMIT $2`,
		target, limit, beforeSeq,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query operations: %w", err)
	}
	defer rows.Close()

	var operations []domain.Operation
	for rows.Next() {
		var op domain.Operation
		var occurredAt time.Time
		var recordedAt sql.NullTime
		var capabilitiesJSON []byte
		var changesJSON, commandMetaJSON, authorizationJSON []byte
		var commandID, commandType, validatorID sql.NullString

		if err := rows.Scan(&op.Seq, &op.ID, &occurredAt, &recordedAt, &op.ActorID, &capabilitiesJSON, &op.PlanID, &op.PlanHash, &op.Class, &changesJSON, &commandID, &commandType, &commandMetaJSON, &authorizationJSON, &validatorID); err != nil {
			return nil, fmt.Errorf("failed to scan operation: %w", err)
		}

		op.OccurredAt = occurredAt
		if recordedAt.Valid {
			op.RecordedAt = recordedAt.Time
		}

		if err := json.Unmarshal(capabilitiesJSON, &op.Capabilities); err != nil {
			return nil, fmt.Errorf("failed to unmarshal capabilities: %w", err)
		}

		if err := json.Unmarshal(changesJSON, &op.Changes); err != nil {
			return nil, fmt.Errorf("failed to unmarshal changes: %w", err)
		}
		decodeCommandMetadata(&op.Command, commandID, commandType, commandMetaJSON)
		if validatorID.Valid {
			op.ValidatorID = validatorID.String
		}
		if len(authorizationJSON) > 0 {
			var evidence domain.AuthorizationEvidence
			if err := json.Unmarshal(authorizationJSON, &evidence); err != nil {
				return nil, fmt.Errorf("invalid authorization evidence: %w", err)
			}
			op.Authorization = &evidence
		}

		operations = append(operations, op)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating operations: %w", err)
	}

	return operations, nil
}

func nullableString(value string) interface{} {
	if value == "" {
		return nil
	}
	return value
}

func encodeCommandAttributes(attributes map[string]interface{}) ([]byte, error) {
	if len(attributes) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(attributes)
}

func decodeCommandMetadata(command *domain.CommandMetadata, id, typ sql.NullString, raw []byte) {
	if id.Valid {
		command.ID = id.String
	}
	if typ.Valid {
		command.Type = typ.String
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &command.Attributes)
	}
}
