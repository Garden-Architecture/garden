package governance

import (
	"context"
	"fmt"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// RecordEvidenceReference appends a Decision-owned association to one existing
// approval and a Content Node at its recorded position. The independently read
// positions are retained; the function does not imply a cross-Ledger commit.
func RecordEvidenceReference(ctx context.Context, people, decisions, content *store.PostgresStore, tenant, grantID, id, decisionID, evidenceID string, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || decisions == nil || content == nil || tenant == "" || grantID == "" || id == "" || decisionID == "" || evidenceID == "" || clock == nil {
		return nil, fmt.Errorf("evidence association unavailable")
	}
	now := clock()
	actor, err := scoped(ctx, tenant, "decision.observe", now)
	if err != nil {
		return nil, err
	}
	if _, err = scoped(ctx, tenant, "ledger.read:content", now); err != nil {
		return nil, fmt.Errorf("content read denied")
	}
	allowed, err := CheckGrant(ctx, people, grantID, actor.Participant, "observe", "content", now)
	if err != nil || !allowed {
		return nil, fmt.Errorf("evidence association authority denied")
	}
	decisionPosition, err := decisions.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return nil, err
	}
	decisionTx, err := decisions.OpenTx(ctx)
	if err != nil {
		return nil, err
	}
	decision, err := decisionTx.GetNode(ctx, decisionID, decisionPosition)
	decisionTx.Rollback()
	if err != nil || field(decision.Meta, "kind") != "plan-approval" || field(decision.Meta, "outcome") != "approved" {
		return nil, fmt.Errorf("approved decision unavailable")
	}
	contentPosition, err := content.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		return nil, err
	}
	contentTx, err := content.OpenTx(ctx)
	if err != nil {
		return nil, err
	}
	evidence, err := contentTx.GetNode(ctx, evidenceID, contentPosition)
	contentTx.Rollback()
	if err != nil || field(evidence.Meta, "version") == "" {
		return nil, fmt.Errorf("versioned evidence unavailable")
	}
	meta := map[string]interface{}{
		"kind": "decision-evidence-reference", "decision_id": decisionID,
		"decision_position": decisionPosition, "content_ledger": "content",
		"evidence_id": evidenceID, "evidence_version": field(evidence.Meta, "version"),
		"content_position": contentPosition, "recorded_by": actor.Participant,
		"observation_authority": grantID,
	}
	intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": id, "title": "Decision evidence reference", "meta": meta}}
	guard := func(call context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
		current := clock()
		principal, e := scoped(call, tenant, "decision.observe", current)
		if e != nil || principal.Participant != actor.Participant || req.ActorID != actor.Participant || len(plan.Expanded) != 1 || plan.Expanded[0].Kind != domain.ChangeCreateNode || plan.Expanded[0].Payload["node_id"] != id {
			return fmt.Errorf("evidence association denied")
		}
		if _, e = scoped(call, tenant, "ledger.read:content", current); e != nil {
			return fmt.Errorf("content read denied")
		}
		ok, e := CheckGrant(call, people, grantID, actor.Participant, "observe", "content", current)
		if e != nil || !ok {
			return fmt.Errorf("evidence association authority revoked")
		}
		return nil
	}
	return appendDecisionIntent(ctx, decisions, tenant, actor.Participant, intent, guard)
}
