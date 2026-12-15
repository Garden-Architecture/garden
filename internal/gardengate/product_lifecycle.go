package gardengate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// ProductLifecyclePolicy is a bounded, optional composition over the existing
// People and Decision Ledgers. It currently evaluates only exact approved
// execution, exact separately approved recovery Plans, and read-only
// inspection/reconciliation. It does not authorize arbitrary intervention,
// cancellation, retries or standing authority.
// A successful result is an observation, not an executable capability.
type ProductLifecyclePolicy struct {
	Product, People *store.PostgresStore
	Approval        Gate
	Tenant, Purpose string
	CheckCredential func(context.Context, auth.Principal, time.Time) error
}

func hasLifecycleScope(p auth.Principal, scope string) bool {
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func (g ProductLifecyclePolicy) EvaluateLifecycle(ctx context.Context, p auth.Principal, r LifecycleRequest, now time.Time) (LifecycleDecision, error) {
	return (LedgerLifecyclePolicy{Ledger: g.Product, People: g.People, Approval: g.Approval, Tenant: g.Tenant, Target: "product", Purpose: g.Purpose, PolicyRef: "garden.product.lifecycle.bounded.v1", CheckCredential: g.CheckCredential}).EvaluateLifecycle(ctx, p, r, now)
}

// LedgerLifecyclePolicy applies the same bounded exact-approval and separately
// granted observation rules to one explicitly configured Ledger. It does not
// add recovery authority, cancellation, retries or cross-Ledger atomicity.
type LedgerLifecyclePolicy struct {
	Ledger, People                     *store.PostgresStore
	Approval                           Gate
	Tenant, Target, Purpose, PolicyRef string
	CheckCredential                    func(context.Context, auth.Principal, time.Time) error
}

func (g LedgerLifecyclePolicy) EvaluateLifecycle(ctx context.Context, p auth.Principal, r LifecycleRequest, now time.Time) (LifecycleDecision, error) {
	deny := LifecycleDecision{Outcome: LifecycleDeny}
	if g.Ledger == nil || g.People == nil || g.CheckCredential == nil || g.Tenant == "" || g.Target == "" || g.Purpose == "" || g.PolicyRef == "" {
		return LifecycleDecision{}, ErrLifecycleUnavailable
	}
	if p.Tenant != g.Tenant || r.Target != g.Target || r.Purpose != g.Purpose || r.PlanID == "" || r.PlanHash == "" || r.Authority == "" || r.Delegation != "" || r.Connection != "" || r.Policy != "" || r.AttemptID != "" || r.EffectiveAt != nil {
		return deny, nil
	}
	if err := g.CheckCredential(ctx, p, now); err != nil {
		return LifecycleDecision{}, fmt.Errorf("credential check unavailable or denied: %w", err)
	}
	tx, err := g.Ledger.OpenTx(ctx)
	if err != nil {
		return LifecycleDecision{}, err
	}
	defer tx.Rollback()
	plan, err := tx.GetPlan(ctx, r.PlanID)
	if err != nil {
		return LifecycleDecision{}, err
	}
	if plan.Hash != r.PlanHash {
		return deny, nil
	}
	until := time.Unix(p.ExpiresAt, 0).UTC()
	switch r.Action {
	case Execute, Initiate, Recover:
		if !hasLifecycleScope(p, "ledger.apply") {
			return deny, nil
		}
		if err := g.Approval.Authorize(ctx, kernel.ApplyRequest{ActorID: p.Participant, PlanID: plan.ID, PlanHash: plan.Hash, ResolutionID: r.Authority}, *plan); err != nil {
			if errors.Is(err, ErrGateDenied) {
				return deny, nil
			}
			return LifecycleDecision{}, err
		}
		approval, err := g.Approval.Approvals.ResolveApproval(ctx, r.Authority)
		if err != nil {
			return LifecycleDecision{}, err
		}
		if approval.ExpiresAt.Before(until) {
			until = approval.ExpiresAt
		}
		grant, err := readNode(ctx, g.People, approval.AuthorityVersion)
		if err != nil {
			return LifecycleDecision{}, err
		}
		expiry, err := time.Parse(time.RFC3339Nano, text(grant.Meta, "effective_until"))
		if err != nil {
			return LifecycleDecision{}, err
		}
		if expiry.Before(until) {
			until = expiry
		}
	case Inspect, Reconcile:
		if !hasLifecycleScope(p, "ledger.read:"+g.Target) {
			return deny, nil
		}
		pos, err := g.People.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil {
			return LifecycleDecision{}, err
		}
		allowed, err := governance.CheckGrantAt(ctx, g.People, r.Authority, p.Participant, "observe", g.Target, pos, now)
		if err != nil {
			return LifecycleDecision{}, err
		}
		if !allowed {
			return deny, nil
		}
		grant, err := readNode(ctx, g.People, r.Authority)
		if err != nil {
			return LifecycleDecision{}, err
		}
		expiry, err := time.Parse(time.RFC3339Nano, text(grant.Meta, "effective_until"))
		if err != nil {
			return LifecycleDecision{}, err
		}
		if expiry.Before(until) {
			until = expiry
		}
	default:
		return deny, nil
	}
	if !until.After(now) {
		return deny, nil
	}
	return LifecycleDecision{Outcome: LifecycleAllow, DecisionRef: r.Authority, AuthorityRef: r.Authority, PolicyRef: g.PolicyRef, EvaluatedAt: now, ValidUntil: until, Conditions: []string{"recheck authority and target at point of use"}}, nil
}
