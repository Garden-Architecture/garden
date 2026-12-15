// Package gardengate evaluates execution evidence at the Kernel effect boundary.
// Authentication and durable decision/authority records are supplied by the
// surrounding composition; an unavailable source must return an error.
package gardengate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
)

// Approval is an authoritative decision reference resolved by the composition.
// It binds one exact plan, the approved executor, and the authority version.
type Approval struct {
	ID, PlanID, PlanHash, Approver, Executor, AuthorityVersion string
	ExpiresAt                                                  time.Time
	Approved                                                   bool
}

type ApprovalSource interface {
	ResolveApproval(context.Context, string) (Approval, error)
}
type AuthoritySource interface {
	CheckExecution(context.Context, string, string, domain.Plan) (bool, error)
}

type Gate struct {
	Approvals ApprovalSource
	Authority AuthoritySource
	Now       func() time.Time
}

var ErrGateDenied = errors.New("gate denied")

// Authorize checks the exact approved plan and re-evaluates execution authority.
// The supplied sources must authenticate identities and consult the real owning
// authority; untrusted caller-supplied claims are not authority evidence.
func (g Gate) Authorize(ctx context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
	if g.Approvals == nil || g.Authority == nil || g.Now == nil {
		return fmt.Errorf("authority unavailable")
	}
	if req.ResolutionID == "" || req.ActorID == "" {
		return fmt.Errorf("%w: approval and executor required", ErrGateDenied)
	}
	a, err := g.Approvals.ResolveApproval(ctx, req.ResolutionID)
	if err != nil {
		return fmt.Errorf("approval unavailable: %w", err)
	}
	if !a.Approved || a.ID != req.ResolutionID || a.PlanID != plan.ID || a.PlanHash != plan.Hash || a.PlanHash != req.PlanHash || a.Executor != req.ActorID || a.Approver == "" || a.AuthorityVersion == "" {
		return fmt.Errorf("%w: approval does not bind this action", ErrGateDenied)
	}
	if a.ExpiresAt.IsZero() || !g.Now().Before(a.ExpiresAt) {
		return fmt.Errorf("%w: approval expired", ErrGateDenied)
	}
	allowed, err := g.Authority.CheckExecution(ctx, req.ActorID, a.AuthorityVersion, plan)
	if err != nil {
		return fmt.Errorf("authority unavailable: %w", err)
	}
	if !allowed {
		return fmt.Errorf("%w: execution authority denied", ErrGateDenied)
	}
	return nil
}
