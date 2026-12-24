package governance

import (
	"context"
	"fmt"

	"garden.local/architecture/internal/store"
)

// VerifyPeopleGenesis confirms that the People Ledger's durable genesis fact
// and owner operation match the expected tenant and owner. It establishes
// provenance only and creates no authority.
func VerifyPeopleGenesis(ctx context.Context, people *store.PostgresStore, tenant, owner string) error {
	if people == nil || people.DB() == nil || tenant == "" || owner == "" {
		return fmt.Errorf("People genesis provenance unavailable")
	}
	var valid bool
	err := store.Connection(ctx, people.DB()).QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM garden_genesis g
		JOIN operations o ON o.op_id = g.genesis_operation_id
		CROSS JOIN LATERAL jsonb_array_elements(o.changes_json) AS c(change)
		WHERE g.singleton = true AND g.tenant_id = $1 AND g.ledger_id = 'people' AND g.owner_id = $2
		  AND o.actor_id = $2 AND c.change->>'kind' = 'CreateNode'
		  AND c.change->'payload'->>'node_id' = $2
		  AND c.change->'payload'->'meta'->>'kind' = 'genesis-owner'
		  AND c.change->'payload'->'meta'->>'tenant_id' = $1
		  AND c.change->'payload'->'meta'->>'ledger_id' = 'people'
	)`, tenant, owner).Scan(&valid)
	if err != nil {
		return fmt.Errorf("People genesis provenance unavailable: %w", err)
	}
	if !valid {
		return fmt.Errorf("People genesis provenance conflicts")
	}
	return nil
}

// VerifyParticipantProvenance confirms that participant was recorded in People
// history under tenant as the founding owner or a participant. It does not
// assert current participant status or authority.
func VerifyParticipantProvenance(ctx context.Context, people *store.PostgresStore, tenant, participant string) error {
	if people == nil || people.DB() == nil || tenant == "" || participant == "" {
		return fmt.Errorf("participant provenance unavailable")
	}
	var valid bool
	err := store.Connection(ctx, people.DB()).QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM operations o
		CROSS JOIN LATERAL jsonb_array_elements(o.changes_json) AS c(change)
		WHERE c.change->>'kind' = 'CreateNode' AND c.change->'payload'->>'node_id' = $1
		  AND (
		    (c.change->'payload'->'meta'->>'kind' = 'genesis-owner' AND c.change->'payload'->'meta'->>'tenant_id' = $2 AND c.change->'payload'->'meta'->>'ledger_id' = 'people')
		    OR (c.change->'payload'->'meta'->>'kind' = 'participant' AND c.change->'payload'->'meta'->>'tenant' = $2)
		  )
	)`, participant, tenant).Scan(&valid)
	if err != nil {
		return fmt.Errorf("participant provenance unavailable: %w", err)
	}
	if !valid {
		return fmt.Errorf("participant provenance unavailable")
	}
	return nil
}

// VerifyGrantProvenance confirms that a historical Decision governance record
// referenced a grant creation fact in the People Ledger with matching subject,
// permission and target Ledger. It does not reactivate or validate current
// authority.
func VerifyGrantProvenance(ctx context.Context, people *store.PostgresStore, id, subject, permission, target string) error {
	if people == nil || people.DB() == nil || id == "" || subject == "" || permission == "" || target == "" {
		return fmt.Errorf("grant provenance unavailable")
	}
	var valid bool
	err := store.Connection(ctx, people.DB()).QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM operations o
		CROSS JOIN LATERAL jsonb_array_elements(o.changes_json) AS c(change)
		WHERE c.change->>'kind' = 'CreateNode' AND c.change->'payload'->>'node_id' = $1
		  AND c.change->'payload'->'meta'->>'kind' = 'authority-grant'
		  AND c.change->'payload'->'meta'->>'subject' = $2
		  AND c.change->'payload'->'meta'->>'permission' = $3
		  AND c.change->'payload'->'meta'->>'target_ledger' = $4
	)`, id, subject, permission, target).Scan(&valid)
	if err != nil {
		return fmt.Errorf("grant provenance unavailable: %w", err)
	}
	if !valid {
		return fmt.Errorf("grant provenance unavailable")
	}
	return nil
}
