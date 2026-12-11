package productledger

import (
	"context"
	"fmt"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// StandingAuthorizer composes generic Gate participant checks with a durable
// People grant and Product-specific effect classification. It never grants
// authority on a missing or unavailable source.
func StandingAuthorizer(people, product *store.PostgresStore, clock func() time.Time) kernel.AuthorizeApply {
	return func(ctx context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
		if people == nil || product == nil || clock == nil || !strings.HasPrefix(req.ResolutionID, "standing:") || plan.ActorID != req.ActorID {
			return fmt.Errorf("standing authority unavailable")
		}
		id := strings.TrimPrefix(req.ResolutionID, "standing:")
		checkedAt := clock().UTC()
		grant, err := governance.ResolveRoutineGrant(ctx, people, id, req.ActorID, "product", checkedAt)
		if err != nil {
			return err
		}
		tx, err := product.OpenTx(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		edits := make([]DescriptionEdit, 0, len(grant.DescriptionEdits))
		for _, edit := range grant.DescriptionEdits {
			edits = append(edits, DescriptionEdit{WorkID: edit.WorkID, FromSHA256: edit.FromSHA256, ToSHA256: edit.ToSHA256})
		}
		if err := CheckRoutineEffects(ctx, tx, plan, RoutineScope{ProductID: grant.TargetResource, JobIDs: grant.AllowedResources, AllowedIncrements: grant.AllowedIncrements, DescriptionEdits: edits, PolicyVersion: grant.PolicyVersion}); err != nil {
			return err
		}
		if req.Authorization != nil {
			*req.Authorization = domain.AuthorizationEvidence{Kind: "standing", Reference: grant.ID, PolicyVersion: grant.PolicyVersion, AuthorityLedger: "people", AuthorityPosition: grant.RecordedPosition, CheckedAt: checkedAt}
		}
		return nil
	}
}
