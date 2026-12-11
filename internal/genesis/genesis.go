// Package genesis establishes one explicitly scoped initial owner on an empty Ledger.
package genesis

import (
	"context"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

type Spec struct {
	TenantID, LedgerID, OwnerID     string
	AuthorityUntil                  time.Time
	RequireDistinctApproverExecutor bool
}

// Establish commits genesis metadata and its owner fact atomically in one
// Ledger. The caller must already possess a verified, genesis-scoped principal.
func Establish(ctx context.Context, st *store.PostgresStore, spec Spec, clock func() time.Time) (*domain.Operation, error) {
	if clock == nil {
		return nil, fmt.Errorf("clock unavailable")
	}
	now := clock()
	p, ok := auth.FromContext(ctx)
	hasScope := false
	for _, scope := range p.Scopes {
		if scope == "garden.genesis" {
			hasScope = true
		}
	}
	if !ok || !hasScope || st == nil || spec.TenantID == "" || spec.LedgerID == "" || spec.OwnerID == "" || p.Tenant != spec.TenantID || p.Participant != spec.OwnerID || p.ExpiresAt <= now.Unix() || !spec.AuthorityUntil.After(now) || spec.AuthorityUntil.After(now.Add(24*time.Hour)) {
		return nil, fmt.Errorf("genesis denied")
	}
	var result *domain.Operation
	err := st.InWriteTransaction(ctx, func(locked context.Context) error {
		var existing bool
		if err := store.Connection(locked, st.DB()).QueryRowContext(locked, `SELECT EXISTS(SELECT 1 FROM garden_genesis)`).Scan(&existing); err != nil {
			return err
		}
		if existing {
			return fmt.Errorf("genesis already established")
		}
		pos, err := st.ResolveAsOf(locked, domain.AsOf{})
		if err != nil {
			return err
		}
		if pos != 0 {
			return fmt.Errorf("genesis requires an empty Ledger")
		}
		intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": spec.OwnerID, "title": "Initial owner", "meta": map[string]interface{}{"kind": "genesis-owner", "tenant_id": spec.TenantID, "ledger_id": spec.LedgerID, "authority_until": spec.AuthorityUntil.UTC().Format(time.RFC3339Nano), "require_distinct_approver_executor": spec.RequireDistinctApproverExecutor}}}
		authorize := func(call context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			actor, verified := auth.FromContext(call)
			current := clock()
			if !verified || actor.Participant != spec.OwnerID || req.ActorID != spec.OwnerID || actor.ExpiresAt <= current.Unix() || !current.Before(spec.AuthorityUntil) || len(plan.Expanded) != 1 {
				return fmt.Errorf("genesis denied")
			}
			ch := plan.Expanded[0]
			m, _ := ch.Payload["meta"].(map[string]interface{})
			if ch.Kind != domain.ChangeCreateNode || ch.Payload["node_id"] != spec.OwnerID || ch.Payload["title"] != "Initial owner" || m["kind"] != "genesis-owner" || m["tenant_id"] != spec.TenantID || m["ledger_id"] != spec.LedgerID || m["authority_until"] != spec.AuthorityUntil.UTC().Format(time.RFC3339Nano) || m["require_distinct_approver_executor"] != spec.RequireDistinctApproverExecutor {
				return fmt.Errorf("genesis scope denied")
			}
			return nil
		}
		svc := kernel.NewService(st, planner.NewPlanner(st, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), authorize)
		plan, err := svc.Plan(locked, kernel.PlanRequest{ActorID: spec.OwnerID, Intents: []domain.Intent{intent}})
		if err != nil {
			return err
		}
		result, err = svc.Apply(locked, kernel.ApplyRequest{ActorID: spec.OwnerID, PlanID: plan.ID, PlanHash: plan.Hash})
		if err != nil {
			return err
		}
		_, err = store.Connection(locked, st.DB()).ExecContext(locked, `INSERT INTO garden_genesis(tenant_id,ledger_id,owner_id,genesis_operation_id,authority_until) VALUES($1,$2,$3,$4,$5)`, spec.TenantID, spec.LedgerID, spec.OwnerID, result.ID, spec.AuthorityUntil.UTC())
		if err != nil {
			return err
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
