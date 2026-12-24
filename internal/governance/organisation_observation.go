package governance

import (
	"context"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// OrganisationEntityObservationPolicyVersion grants one entity only; it does
// not permit relationship traversal, Material disclosure or general history.
const OrganisationEntityObservationPolicyVersion = "garden.organisation.entity-observe.v1"

func ResolveOrganisationEntityObservationGrant(ctx context.Context, people *store.PostgresStore, id, actor, entity, purpose string, at time.Time) (Grant, error) {
	if people == nil || id == "" || actor == "" || entity == "" || purpose == "" || at.IsZero() {
		return Grant{}, ErrProductObservationUnavailable
	}
	position, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return Grant{}, ErrProductObservationUnavailable
	}
	ok, err := checkGrantAt(ctx, people, id, actor, "observe-entity", "organisation", position, at)
	if err != nil {
		return Grant{}, fmt.Errorf("%w: People authority", ErrProductObservationUnavailable)
	}
	if !ok {
		return Grant{}, ErrProductObservationDenied
	}
	tx, err := people.OpenTx(ctx)
	if err != nil {
		return Grant{}, ErrProductObservationUnavailable
	}
	defer tx.Rollback()
	n, err := tx.GetNode(ctx, id, position)
	if err != nil || n == nil {
		return Grant{}, ErrProductObservationUnavailable
	}
	if field(n.Meta, "target_resource") != entity || field(n.Meta, "purpose") != purpose || field(n.Meta, "policy_version") != OrganisationEntityObservationPolicyVersion {
		return Grant{}, ErrProductObservationDenied
	}
	if _, ok := n.Meta["allowed_resources"]; ok {
		return Grant{}, ErrProductObservationUnavailable
	}
	if _, ok := n.Meta["allowed_increments"]; ok {
		return Grant{}, ErrProductObservationUnavailable
	}
	return Grant{ID: id, Subject: actor, Permission: "observe-entity", TargetLedger: "organisation", TargetResource: entity, Purpose: purpose, PolicyVersion: OrganisationEntityObservationPolicyVersion, RecordedPosition: position}, nil
}
