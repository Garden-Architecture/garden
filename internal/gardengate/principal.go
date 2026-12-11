package gardengate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
)

// PrincipalGate rejects caller-provided actor identifiers that differ from a
// verified principal. The expected tenant is supplied by trusted composition.
type PrincipalGate struct {
	Gate            Gate
	Tenant          string
	Standing        kernel.AuthorizeApply
	CheckCredential func(context.Context, auth.Principal, time.Time) error
	CheckConnection func(context.Context, auth.Principal, string, string, time.Time) (int64, error)
}

type connectionKey struct{}
type connectionRef struct{ id, purpose string }

// WithConnection carries an already checked request reference to the effect
// boundary. It is never accepted as proof: the Gate resolves it again.
func WithConnection(ctx context.Context, id, purpose string) context.Context {
	return context.WithValue(ctx, connectionKey{}, connectionRef{id, purpose})
}

func (g PrincipalGate) Authorize(ctx context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
	p, ok := auth.FromContext(ctx)
	if !ok || g.Gate.Now == nil || p.ExpiresAt <= g.Gate.Now().Unix() || g.Tenant == "" || p.Tenant != g.Tenant || p.Participant != req.ActorID {
		return fmt.Errorf("authenticated participant required")
	}
	if g.CheckCredential != nil {
		if err := g.CheckCredential(ctx, p, g.Gate.Now()); err != nil {
			return fmt.Errorf("credential unavailable or revoked")
		}
	}
	var ref connectionRef
	var connectionPosition int64
	if g.CheckConnection != nil {
		ref, ok = ctx.Value(connectionKey{}).(connectionRef)
		if !ok || ref.id == "" || ref.purpose == "" {
			return fmt.Errorf("connection required")
		}
		var err error
		connectionPosition, err = g.CheckConnection(ctx, p, ref.id, ref.purpose, g.Gate.Now())
		if err != nil {
			if errors.Is(err, governance.ErrConnectionDenied) {
				return fmt.Errorf("connection denied: %w", err)
			}
			return fmt.Errorf("connection unavailable: %w", err)
		}
	}
	recordConnection := func() {
		if req.Authorization != nil && g.CheckConnection != nil {
			req.Authorization.ConnectionID = ref.id
			req.Authorization.ConnectionPurpose = ref.purpose
			req.Authorization.ConnectionPosition = connectionPosition
		}
	}
	allowed := false
	for _, scope := range p.Scopes {
		if scope == "ledger.apply" {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("execution scope required")
	}
	if strings.HasPrefix(req.ResolutionID, "standing:") {
		if g.Standing == nil {
			return fmt.Errorf("standing policy unavailable")
		}
		if err := g.Standing(ctx, req, plan); err != nil {
			return err
		}
		if req.Authorization != nil {
			req.Authorization.CredentialID = p.CredentialID
		}
		recordConnection()
		return nil
	}
	if err := g.Gate.Authorize(ctx, req, plan); err != nil {
		return err
	}
	if req.Authorization != nil {
		*req.Authorization = domain.AuthorizationEvidence{Kind: "approval", Reference: req.ResolutionID, CredentialID: p.CredentialID, CheckedAt: g.Gate.Now().UTC()}
	}
	recordConnection()
	return nil
}
