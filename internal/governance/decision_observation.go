package governance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/store"
)

// DecisionObservationPolicyVersion authorises observation of exactly one
// Decision-owned record. It does not permit Ledger-wide reads, traversal,
// mutation, execution or independent access to associated Materials.
const DecisionObservationPolicyVersion = "garden.decision.observe.v1"

const decisionObservationScope = "ledger.observe-decision:decision"

var ErrDecisionObservationDenied = errors.New("Decision observation denied")
var ErrDecisionObservationUnavailable = errors.New("Decision observation authority unavailable")

func validDecisionObservationGrant(g Grant) bool {
	valid := func(s string) bool { return s != "" && s != "*" && len(s) <= 512 && strings.TrimSpace(s) == s }
	return g.TargetLedger == "decision" && valid(g.TargetResource) && valid(g.Purpose) && len(g.Purpose) <= 256 && g.PolicyVersion == DecisionObservationPolicyVersion && len(g.AllowedResources) == 0 && len(g.AllowedIncrements) == 0 && len(g.DescriptionEdits) == 0
}

// ResolveDecisionObservationGrant resolves one exact, purpose-bound People
// authority fact for a single Decision. The response boundary must separately
// validate the credential and Trusted Connection and re-evaluate authority at
// the disclosure boundary.
func ResolveDecisionObservationGrant(ctx context.Context, people *store.PostgresStore, id, actor, decisionID, purpose string, at time.Time) (Grant, error) {
	if people == nil || id == "" || actor == "" || decisionID == "" || purpose == "" || at.IsZero() {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	position, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	ok, err := checkGrantAt(ctx, people, id, actor, "observe-decision", "decision", position, at)
	if err != nil {
		return Grant{}, fmt.Errorf("%w: People authority", ErrDecisionObservationUnavailable)
	}
	if !ok {
		return Grant{}, ErrDecisionObservationDenied
	}
	tx, err := people.OpenTx(ctx)
	if err != nil {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	defer tx.Rollback()
	n, err := tx.GetNode(ctx, id, position)
	if err != nil || n == nil {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	if field(n.Meta, "target_resource") != decisionID || field(n.Meta, "purpose") != purpose {
		return Grant{}, ErrDecisionObservationDenied
	}
	if field(n.Meta, "policy_version") != DecisionObservationPolicyVersion {
		return Grant{}, ErrDecisionObservationDenied
	}
	if _, ok := n.Meta["allowed_resources"]; ok {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	if _, ok := n.Meta["allowed_increments"]; ok {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	if _, ok := n.Meta["description_edits"]; ok {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	g := Grant{ID: id, Subject: actor, Permission: "observe-decision", TargetLedger: "decision", TargetResource: decisionID, Purpose: purpose, PolicyVersion: DecisionObservationPolicyVersion, RecordedPosition: position}
	if !validDecisionObservationGrant(g) {
		return Grant{}, ErrDecisionObservationUnavailable
	}
	return g, nil
}
