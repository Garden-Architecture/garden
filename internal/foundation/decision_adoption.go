package foundation

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"garden.local/architecture/internal/decisionledger"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/store"
)

// AdoptDecision binds an existing unbound Decision Ledger to the exact tenant
// and Decision validator. It requires the founding owner's genesis authority,
// an active Decision manage grant, verified People and Decision provenance and
// current validator compatibility. Historical operations remain unchanged and
// unlabelled; only operations accepted after adoption carry the validator.
func AdoptDecision(ctx context.Context, people, target *store.PostgresStore, tenant, owner, manager string, clock func() time.Time) error {
	if people == nil || target == nil || people == target || people.DB() == nil || target.DB() == nil || tenant == "" || owner == "" || manager == "" || clock == nil {
		return fmt.Errorf("Decision adoption unavailable")
	}
	now := clock()
	if now.IsZero() {
		return fmt.Errorf("Decision adoption unavailable")
	}
	if err := requireDecisionFoundation(ctx, people, tenant, owner, manager, now); err != nil {
		return fmt.Errorf("Decision adoption authority: %w", err)
	}
	if err := governance.VerifyPeopleGenesis(ctx, people, tenant, owner); err != nil {
		return fmt.Errorf("Decision adoption tenant provenance: %w", err)
	}
	expected := ledgeridentity.Identity{Tenant: tenant, Ledger: decisionledger.LedgerID, Validator: decisionledger.ValidatorID}
	if ledgeridentity.Require(ctx, target, expected) == nil {
		if err := ledgeridentity.RequireActiveValidator(ctx, target, decisionledger.ValidatorID); err != nil {
			return fmt.Errorf("Decision identity validator unavailable: %w", err)
		}
		return nil
	}
	var bound bool
	if err := target.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM garden_ledger_identity)`).Scan(&bound); err != nil || bound {
		return fmt.Errorf("Decision identity unavailable or conflicts")
	}
	participants := map[string]bool{}
	grants := map[string]bool{}
	if err := ledgeridentity.Adopt(ctx, target, expected, now, func(locked context.Context, tx store.Tx) error {
		return verifyDecisionAdoptionHistory(locked, tx, people, target, tenant, participants, grants)
	}); err != nil {
		return fmt.Errorf("Decision identity not adopted: %w", err)
	}
	if err := ledgeridentity.RequireActiveValidator(ctx, target, decisionledger.ValidatorID); err != nil {
		return fmt.Errorf("Decision identity validator unavailable: %w", err)
	}
	return nil
}

func verifyDecisionAdoptionHistory(ctx context.Context, tx store.Tx, people, target *store.PostgresStore, tenant string, participants, grants map[string]bool) error {
	var genesis bool
	if err := store.Connection(ctx, target.DB()).QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM garden_genesis)`).Scan(&genesis); err != nil {
		return fmt.Errorf("Decision genesis provenance unavailable: %w", err)
	}
	if genesis {
		return fmt.Errorf("Decision genesis conflicts with adoption")
	}
	if err := tx.VerifyGraphProjections(ctx); err != nil {
		return fmt.Errorf("Decision projection integrity: %w", err)
	}
	operations, err := decisionHistory(ctx, target)
	if err != nil {
		return err
	}
	references, err := decisionledger.InspectHistory(operations)
	if err != nil {
		return fmt.Errorf("Decision history provenance: %w", err)
	}
	for _, op := range operations {
		if participants[op.ActorID] {
			continue
		}
		if err := governance.VerifyParticipantProvenance(ctx, people, tenant, op.ActorID); err != nil {
			return fmt.Errorf("Decision actor provenance: %w", err)
		}
		participants[op.ActorID] = true
	}
	for _, ref := range references {
		key := ref.Grant + "\x00" + ref.Subject + "\x00" + ref.Permission + "\x00" + ref.Target
		if grants[key] {
			continue
		}
		if err := governance.VerifyGrantProvenance(ctx, people, ref.Grant, ref.Subject, ref.Permission, ref.Target); err != nil {
			return fmt.Errorf("Decision authority provenance: %w", err)
		}
		grants[key] = true
	}
	if err := decisionledger.Validator(tenant)(ctx, tx, domain.Plan{}); err != nil {
		return fmt.Errorf("Decision validator compatibility: %w", err)
	}
	return nil
}

func decisionHistory(ctx context.Context, target *store.PostgresStore) ([]domain.Operation, error) {
	rows, err := store.Connection(ctx, target.DB()).QueryContext(ctx, `SELECT seq, op_id, actor_id, plan_id, plan_hash, changes_json, validator_id FROM operations ORDER BY seq`)
	if err != nil {
		return nil, fmt.Errorf("Decision history unavailable: %w", err)
	}
	defer rows.Close()
	var operations []domain.Operation
	var position int64
	for rows.Next() {
		var op domain.Operation
		var changesJSON []byte
		var validatorID sql.NullString
		if err := rows.Scan(&op.Seq, &op.ID, &op.ActorID, &op.PlanID, &op.PlanHash, &changesJSON, &validatorID); err != nil {
			return nil, fmt.Errorf("Decision history unavailable: %w", err)
		}
		if op.Seq <= position {
			return nil, fmt.Errorf("Decision history out of order")
		}
		position = op.Seq
		if validatorID.Valid {
			op.ValidatorID = validatorID.String
		}
		if err := json.Unmarshal(changesJSON, &op.Changes); err != nil {
			return nil, fmt.Errorf("Decision history malformed: %w", err)
		}
		operations = append(operations, op)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("Decision history unavailable: %w", err)
	}
	return operations, nil
}
