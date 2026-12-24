package foundation

import (
	"context"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/decisionledger"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/store"
)

// EstablishDecision binds only an empty, independently configured Decision
// Ledger to one fixed tenant, Ledger identity and validator. It cannot adopt,
// rewrite or validate historical Decisions and does not confer effect,
// administration or Ledger-wide observation authority.
func EstablishDecision(ctx context.Context, people, target *store.PostgresStore, tenant, owner, manager string, clock func() time.Time) error {
	if people == nil || target == nil || people == target || people.DB() == nil || target.DB() == nil || tenant == "" || owner == "" || manager == "" || clock == nil {
		return fmt.Errorf("Decision foundation unavailable")
	}
	now := clock()
	if err := requireDecisionFoundation(ctx, people, tenant, owner, manager, now); err != nil {
		return err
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
	if err := ledgeridentity.BindNew(ctx, target, expected, now); err != nil {
		return fmt.Errorf("Decision identity not established: %w", err)
	}
	if err := ledgeridentity.RequireActiveValidator(ctx, target, decisionledger.ValidatorID); err != nil {
		return fmt.Errorf("Decision identity validator unavailable: %w", err)
	}
	return nil
}

func requireDecisionFoundation(ctx context.Context, people *store.PostgresStore, tenant, owner, manager string, now time.Time) error {
	p, ok := auth.FromContext(ctx)
	if !ok || p.Tenant != tenant || p.Participant != owner || p.ExpiresAt <= now.Unix() {
		return fmt.Errorf("Decision foundation denied")
	}
	scoped := false
	for _, s := range p.Scopes {
		if s == "garden.genesis" {
			scoped = true
		}
	}
	if !scoped {
		return fmt.Errorf("Decision foundation denied")
	}
	allowed, err := governance.CheckGrant(ctx, people, manager, owner, "manage", decisionledger.LedgerID, now)
	if err != nil || !allowed {
		return fmt.Errorf("Decision management unavailable or denied")
	}
	return nil
}
