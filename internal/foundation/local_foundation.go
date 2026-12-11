package foundation

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/productledger"
	"garden.local/architecture/internal/store"
)

// FoundationReceipt reports separately committed facts. An error does not
// imply that preceding facts were rolled back: the two Ledgers are separate.
type FoundationReceipt struct {
	GenesisOperation string `json:"genesis_operation,omitempty"`
	ManagerOperation string `json:"manager_operation,omitempty"`
	ProductBound     bool   `json:"product_bound"`
}

// EstablishLocalFoundation builds only the initial finite manager authority
// and Product validator binding. A separately authenticated founder must
// hold both genesis and grant scopes. Repeated calls verify existing facts.
func EstablishLocalFoundation(ctx context.Context, people, product *store.PostgresStore, tenant, owner, managerID string, clock func() time.Time) (FoundationReceipt, error) {
	var result FoundationReceipt
	if people == nil || product == nil || clock == nil || tenant == "" || owner == "" || managerID == "" {
		return result, fmt.Errorf("foundation unavailable")
	}
	now := clock()
	p, ok := auth.FromContext(ctx)
	genesisScope, grantScope := false, false
	for _, s := range p.Scopes {
		if s == "garden.genesis" {
			genesisScope = true
		}
		if s == "people.grant" {
			grantScope = true
		}
	}
	if !ok || p.Tenant != tenant || p.Participant != owner || !genesisScope || !grantScope || p.ExpiresAt <= now.Unix() {
		return result, fmt.Errorf("foundation denied")
	}
	var recordedTenant, recordedLedger, recordedOwner string
	err := people.DB().QueryRowContext(ctx, `SELECT tenant_id,ledger_id,owner_id,genesis_operation_id FROM garden_genesis WHERE singleton=true`).Scan(&recordedTenant, &recordedLedger, &recordedOwner, &result.GenesisOperation)
	if err == sql.ErrNoRows {
		op, e := genesis.Establish(ctx, people, genesis.Spec{TenantID: tenant, LedgerID: "people", OwnerID: owner, AuthorityUntil: now.Add(time.Hour)}, clock)
		if e != nil {
			return result, fmt.Errorf("People genesis not established: %w", e)
		}
		result.GenesisOperation = op.ID
	} else if err != nil {
		return result, fmt.Errorf("People genesis unavailable: %w", err)
	} else if recordedTenant != tenant || recordedLedger != "people" || recordedOwner != owner {
		return result, fmt.Errorf("People genesis conflicts")
	}
	// Determine prior identity from authoritative operations, not the mutable
	// Node projection. A damaged projection must not authorize a new grant.
	err = people.DB().QueryRowContext(ctx, `SELECT op_id FROM operations, LATERAL jsonb_array_elements(changes_json) WITH ORDINALITY AS c(change,ord) WHERE change->>'kind'='CreateNode' AND change->'payload'->>'node_id'=$1 ORDER BY seq,ord LIMIT 1`, managerID).Scan(&result.ManagerOperation)
	if err == sql.ErrNoRows {
		g := governance.Grant{ID: managerID, Subject: owner, Permission: "manage", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(29 * 24 * time.Hour)}
		op, e := governance.CreateGrant(ctx, people, tenant, g, clock)
		if e != nil {
			return result, fmt.Errorf("manager authority not established: %w", e)
		}
		result.ManagerOperation = op.ID
	} else if err != nil {
		return result, fmt.Errorf("manager authority unavailable: %w", err)
	} else {
		allowed, e := governance.CheckGrant(ctx, people, managerID, owner, "manage", "product", clock())
		if e != nil || !allowed {
			return result, fmt.Errorf("existing manager authority conflicts or is inactive")
		}
	}
	expected := ledgeridentity.Identity{Tenant: tenant, Ledger: "product", Validator: productledger.ValidatorID}
	err = ledgeridentity.Require(ctx, product, expected)
	if err != nil {
		var bound bool
		if e := product.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM garden_ledger_identity)`).Scan(&bound); e != nil {
			return result, fmt.Errorf("Product identity unavailable: %w", e)
		}
		if bound {
			return result, fmt.Errorf("Product identity conflicts")
		}
		if e := ledgeridentity.BindNew(ctx, product, expected, clock()); e != nil {
			return result, fmt.Errorf("Product identity not established: %w", e)
		}
	}
	result.ProductBound = true
	return result, nil
}
