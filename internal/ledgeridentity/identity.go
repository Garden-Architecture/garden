// Package ledgeridentity provisions the immutable identity of a new Ledger.
package ledgeridentity

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

type Identity struct{ Tenant, Ledger, Validator string }

// BindNew establishes identity on an empty Ledger using an authenticated
// provisioning principal. It cannot adopt or rewrite an existing Ledger.
func BindNew(ctx context.Context, st *store.PostgresStore, id Identity, now time.Time) error {
	p, ok := auth.FromContext(ctx)
	scoped := false
	for _, scope := range p.Scopes {
		if scope == "garden.genesis" {
			scoped = true
		}
	}
	if !ok || !scoped || st == nil || id.Tenant == "" || id.Ledger == "" || id.Validator == "" || p.Tenant != id.Tenant || p.ExpiresAt <= now.Unix() {
		return fmt.Errorf("ledger provisioning denied")
	}
	return st.InWriteTransaction(ctx, func(locked context.Context) error {
		pos, err := st.ResolveAsOf(locked, domain.AsOf{})
		if err != nil {
			return err
		}
		if pos != 0 {
			return fmt.Errorf("ledger binding requires empty history")
		}
		_, err = store.Connection(locked, st.DB()).ExecContext(locked, `INSERT INTO garden_ledger_identity(tenant_id,ledger_id,validator_id) VALUES($1,$2,$3)`, id.Tenant, id.Ledger, id.Validator)
		return err
	})
}

// Require verifies service configuration against durable identity.
func Require(ctx context.Context, st *store.PostgresStore, expected Identity) error {
	var actual Identity
	err := st.DB().QueryRowContext(ctx, `SELECT tenant_id,ledger_id,validator_id FROM garden_ledger_identity WHERE singleton`).Scan(&actual.Tenant, &actual.Ledger, &actual.Validator)
	if err == sql.ErrNoRows {
		return fmt.Errorf("ledger identity not provisioned")
	}
	if err != nil {
		return fmt.Errorf("ledger identity unavailable: %w", err)
	}
	if actual != expected {
		return fmt.Errorf("ledger identity mismatch")
	}
	return nil
}

// RequireActiveValidator prevents a service from starting when its registered
// implementation cannot enforce the validator selected by Ledger history.
func RequireActiveValidator(ctx context.Context, st *store.PostgresStore, allowed ...string) error {
	tx, err := st.OpenTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, err := tx.RequiredValidator(ctx)
	if err != nil {
		return err
	}
	for _, candidate := range allowed {
		if id != "" && id == candidate {
			return nil
		}
	}
	return fmt.Errorf("active ledger validator unavailable")
}
