package governance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// ProductObservationPolicyVersion is a reference policy for an explicit,
// purpose-bound observation grant. It is distinct from Ledger-wide observe.
const ProductObservationPolicyVersion = "garden.product.observe.v1"

// ProductSubtreeObservationPolicyVersion requires an explicit root and,
// independently, an explicit contains-traversal permission.
const ProductSubtreeObservationPolicyVersion = "garden.product.observe.v2"

var ErrProductObservationDenied = errors.New("Product observation denied")
var ErrProductObservationUnavailable = errors.New("Product observation authority unavailable")

// ResolveProductObservationGrant resolves a scoped People authority fact at a
// recorded position. It does not itself disclose a record, authenticate a
// participant or prove atomicity with an independently authoritative Product
// Ledger. The response boundary must separately verify membership and
// disclosure conditions, and re-evaluate authority when appropriate.
func ResolveProductObservationGrant(ctx context.Context, people *store.PostgresStore, id, actor, productID, purpose string, at time.Time) (Grant, error) {
	if people == nil || id == "" || actor == "" || productID == "" || purpose == "" || at.IsZero() {
		return Grant{}, ErrProductObservationUnavailable
	}
	position, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return Grant{}, ErrProductObservationUnavailable
	}
	ok, err := checkGrantAt(ctx, people, id, actor, "observe-product", "product", position, at)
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
	version := field(n.Meta, "policy_version")
	if field(n.Meta, "target_resource") != productID || field(n.Meta, "purpose") != purpose || (version != ProductObservationPolicyVersion && version != ProductSubtreeObservationPolicyVersion) {
		return Grant{}, ErrProductObservationDenied
	}
	result := Grant{ID: id, Subject: actor, Permission: "observe-product", TargetLedger: "product", TargetResource: productID, Purpose: purpose, PolicyVersion: version, RecordedPosition: position}
	if version == ProductSubtreeObservationPolicyVersion {
		roots, ok := n.Meta["allowed_resources"].([]interface{})
		if !ok || len(roots) != 1 {
			return Grant{}, ErrProductObservationUnavailable
		}
		root, ok := roots[0].(string)
		if !ok || root == "" || root == "*" {
			return Grant{}, ErrProductObservationUnavailable
		}
		result.AllowedResources = []string{root}
		if raw, present := n.Meta["allowed_increments"]; present {
			values, ok := raw.([]interface{})
			if !ok || len(values) > 1 {
				return Grant{}, ErrProductObservationUnavailable
			}
			for _, value := range values {
				s, ok := value.(string)
				if !ok || s != "contains" {
					return Grant{}, ErrProductObservationUnavailable
				}
				result.AllowedIncrements = append(result.AllowedIncrements, s)
			}
		}
	}
	return result, nil
}
