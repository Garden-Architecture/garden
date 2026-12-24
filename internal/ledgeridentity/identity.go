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

// VerifyAdoption inspects an existing Ledger inside the adoption write
// transaction. It must verify provenance and validator compatibility without
// mutating history.
type VerifyAdoption func(context.Context, store.Tx) error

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

// Adopt binds an existing non-empty Ledger to a fixed identity after the
// caller has independently verified provenance and compatibility inside the
// same writer transaction. It neither appends nor rewrites history.
func Adopt(ctx context.Context, st *store.PostgresStore, id Identity, now time.Time, verify VerifyAdoption) error {
	p, ok := auth.FromContext(ctx)
	scoped := false
	for _, scope := range p.Scopes {
		if scope == "garden.genesis" {
			scoped = true
		}
	}
	if !ok || !scoped || st == nil || st.DB() == nil || id.Tenant == "" || id.Ledger == "" || id.Validator == "" || now.IsZero() || p.Tenant != id.Tenant || p.ExpiresAt <= now.Unix() || verify == nil {
		return fmt.Errorf("ledger adoption denied")
	}
	return st.InWriteTransaction(ctx, func(locked context.Context) error {
		runner := store.Connection(locked, st.DB())
		if _, err := runner.ExecContext(locked, `LOCK TABLE garden_ledger_identity IN EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("ledger identity unavailable: %w", err)
		}
		if _, err := runner.ExecContext(locked, `LOCK TABLE operations IN SHARE MODE`); err != nil {
			return fmt.Errorf("ledger history unavailable: %w", err)
		}
		var bound bool
		if err := runner.QueryRowContext(locked, `SELECT EXISTS(SELECT 1 FROM garden_ledger_identity)`).Scan(&bound); err != nil {
			return fmt.Errorf("ledger identity unavailable: %w", err)
		}
		if bound {
			return fmt.Errorf("ledger identity already provisioned")
		}
		position, err := st.ResolveAsOf(locked, domain.AsOf{})
		if err != nil {
			return err
		}
		if position <= 0 {
			return fmt.Errorf("ledger adoption requires existing history")
		}
		tx, err := st.OpenTx(locked)
		if err != nil {
			return err
		}
		var transition bool
		if err := runner.QueryRowContext(locked, `SELECT EXISTS(SELECT 1 FROM operations, jsonb_array_elements(changes_json) AS c(change) WHERE c.change->>'kind' = 'ActivateValidator')`).Scan(&transition); err != nil {
			return fmt.Errorf("ledger validator history unavailable: %w", err)
		}
		if transition {
			return fmt.Errorf("ledger validator binding conflicts")
		}
		var labelled bool
		if err := runner.QueryRowContext(locked, `SELECT EXISTS(SELECT 1 FROM operations WHERE validator_id IS NOT NULL)`).Scan(&labelled); err != nil {
			return fmt.Errorf("ledger validator history unavailable: %w", err)
		}
		if labelled {
			return fmt.Errorf("ledger validator history conflicts")
		}
		if err := verify(locked, tx); err != nil {
			return err
		}
		after, err := st.ResolveAsOf(locked, domain.AsOf{})
		if err != nil {
			return err
		}
		if after != position {
			return fmt.Errorf("ledger history changed during adoption")
		}
		if _, err := runner.ExecContext(locked, `INSERT INTO garden_ledger_identity(tenant_id,ledger_id,validator_id) VALUES($1,$2,$3)`, id.Tenant, id.Ledger, id.Validator); err != nil {
			return fmt.Errorf("ledger identity not provisioned: %w", err)
		}
		return nil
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

// RequireActiveBinding verifies that a Ledger has a durable identity for
// exactly tenant and ledger, and that its registered validator remains the
// active validator selected by Ledger history. Read-only compositions that do
// not implement a domain validator use this to fail closed when identity or
// source state cannot be established.
func RequireActiveBinding(ctx context.Context, st *store.PostgresStore, tenant, ledger string) error {
	if st == nil || st.DB() == nil || tenant == "" || ledger == "" {
		return fmt.Errorf("ledger identity unavailable")
	}
	var actual Identity
	err := st.DB().QueryRowContext(ctx, `SELECT tenant_id,ledger_id,validator_id FROM garden_ledger_identity WHERE singleton`).Scan(&actual.Tenant, &actual.Ledger, &actual.Validator)
	if err == sql.ErrNoRows {
		return fmt.Errorf("ledger identity not provisioned")
	}
	if err != nil {
		return fmt.Errorf("ledger identity unavailable: %w", err)
	}
	tx, err := st.OpenTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	active, err := tx.RequiredValidator(ctx)
	if err != nil {
		return err
	}
	return validateActiveBinding(actual, tenant, ledger, active)
}

func validateActiveBinding(actual Identity, tenant, ledger, active string) error {
	if actual.Tenant != tenant || actual.Ledger != ledger || actual.Validator == "" {
		return fmt.Errorf("ledger identity mismatch")
	}
	if active == "" || active != actual.Validator {
		return fmt.Errorf("active ledger validator unavailable")
	}
	return nil
}
