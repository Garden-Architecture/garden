package foundation

import (
	"context"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/organisationledger"
	"garden.local/architecture/internal/store"
)

// EstablishOrganisation binds only an empty, independently configured target.
// Binding is not a domain effect or a cross-Ledger transaction. Every later
// Plan and Apply still requires its own current target authority and Gate.
func EstablishOrganisation(ctx context.Context, people, target *store.PostgresStore, tenant, owner, manager string, clock func() time.Time) error {
	if people == nil || target == nil || people == target || tenant == "" || owner == "" || manager == "" || clock == nil {
		return fmt.Errorf("Organisation foundation unavailable")
	}
	p, ok := auth.FromContext(ctx)
	if !ok || p.Tenant != tenant || p.Participant != owner || p.ExpiresAt <= clock().Unix() {
		return fmt.Errorf("Organisation foundation denied")
	}
	scoped := false
	for _, s := range p.Scopes {
		if s == "garden.genesis" {
			scoped = true
		}
	}
	if !scoped {
		return fmt.Errorf("Organisation foundation denied")
	}
	allowed, err := governance.CheckGrant(ctx, people, manager, owner, "manage", "organisation", clock())
	if err != nil || !allowed {
		return fmt.Errorf("Organisation management unavailable or denied")
	}
	expected := ledgeridentity.Identity{Tenant: tenant, Ledger: "organisation", Validator: organisationledger.ValidatorID}
	if ledgeridentity.Require(ctx, target, expected) == nil {
		return nil
	}
	var bound bool
	if err = target.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM garden_ledger_identity)`).Scan(&bound); err != nil || bound {
		return fmt.Errorf("Organisation identity unavailable or conflicts")
	}
	if err = ledgeridentity.BindNew(ctx, target, expected, clock()); err != nil {
		return fmt.Errorf("Organisation identity not established: %w", err)
	}
	return nil
}
