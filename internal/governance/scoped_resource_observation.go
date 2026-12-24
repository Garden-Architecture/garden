package governance

import (
	"context"
	"fmt"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// MaterialMetadataObservationPolicyVersion authorises one Material's metadata
// under one named Product and Node. It never grants access to content bytes.
const MaterialMetadataObservationPolicyVersion = "garden.product.material-metadata.v1"
const MaterialContentObservationPolicyVersion = "garden.product.material-content.v1"
const ProductContributionObservationPolicyVersion = "garden.product.contribution.v1"

func validScopedResourceObservationGrant(g Grant, policy string) bool {
	valid := func(s string) bool { return s != "" && s != "*" && len(s) <= 512 && strings.TrimSpace(s) == s }
	return g.TargetLedger == "product" && valid(g.TargetResource) && valid(g.Purpose) && len(g.Purpose) <= 256 && g.PolicyVersion == policy && len(g.AllowedResources) == 2 && valid(g.AllowedResources[0]) && valid(g.AllowedResources[1]) && len(g.AllowedIncrements) == 0 && len(g.DescriptionEdits) == 0
}

func ResolveMaterialMetadataObservationGrant(ctx context.Context, people *store.PostgresStore, id, actor, product, node, material, purpose string, at time.Time) (Grant, error) {
	return resolveScopedResourceObservationGrant(ctx, people, id, actor, product, node, material, purpose, "observe-material-metadata", MaterialMetadataObservationPolicyVersion, at)
}

func ResolveMaterialContentObservationGrant(ctx context.Context, people *store.PostgresStore, id, actor, product, node, material, purpose string, at time.Time) (Grant, error) {
	return resolveScopedResourceObservationGrant(ctx, people, id, actor, product, node, material, purpose, "observe-material-content", MaterialContentObservationPolicyVersion, at)
}

func ResolveProductContributionObservationGrant(ctx context.Context, people *store.PostgresStore, id, actor, product, node, relation, purpose string, at time.Time) (Grant, error) {
	return resolveScopedResourceObservationGrant(ctx, people, id, actor, product, node, relation, purpose, "observe-product-contribution", ProductContributionObservationPolicyVersion, at)
}

func resolveScopedResourceObservationGrant(ctx context.Context, people *store.PostgresStore, id, actor, product, node, material, purpose, permission, policy string, at time.Time) (Grant, error) {
	if people == nil || id == "" || actor == "" || product == "" || node == "" || material == "" || purpose == "" || at.IsZero() {
		return Grant{}, ErrProductObservationUnavailable
	}
	position, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return Grant{}, ErrProductObservationUnavailable
	}
	ok, err := checkGrantAt(ctx, people, id, actor, permission, "product", position, at)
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
	// Metadata disclosure has no traversal or amendment semantics. Reject
	// inconsistent records rather than silently ignoring unexpected scope.
	if _, ok := n.Meta["allowed_increments"]; ok {
		return Grant{}, ErrProductObservationUnavailable
	}
	if _, ok := n.Meta["description_edits"]; ok {
		return Grant{}, ErrProductObservationUnavailable
	}
	raw, ok := n.Meta["allowed_resources"].([]interface{})
	if !ok || len(raw) != 2 {
		return Grant{}, ErrProductObservationUnavailable
	}
	p, ok1 := raw[0].(string)
	parent, ok2 := raw[1].(string)
	if !ok1 || !ok2 {
		return Grant{}, ErrProductObservationUnavailable
	}
	g := Grant{ID: id, Subject: actor, Permission: permission, TargetLedger: "product", TargetResource: field(n.Meta, "target_resource"), Purpose: field(n.Meta, "purpose"), PolicyVersion: field(n.Meta, "policy_version"), AllowedResources: []string{p, parent}, RecordedPosition: position}
	if !validScopedResourceObservationGrant(g, policy) {
		return Grant{}, ErrProductObservationUnavailable
	}
	if p != product || parent != node || g.TargetResource != material || g.Purpose != purpose {
		return Grant{}, ErrProductObservationDenied
	}
	return g, nil
}
