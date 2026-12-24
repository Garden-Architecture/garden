package governance

import (
	"context"
	"fmt"
	"strings"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// Participant is a tenant-scoped People Ledger identity. Creating or revoking
// it records only the participant node; credentials, identity bindings and
// Trusted Connections remain separate facts that fail closed when the
// participant is inactive.
type Participant struct {
	ID    string
	Title string
}

func validParticipantID(id string) bool {
	if id == "" || len(id) > 200 || strings.TrimSpace(id) != id {
		return false
	}
	for _, reserved := range []string{"grant:", "credential:", "connection:", "binding:", "link:", "plan:", "op:", "material:"} {
		if strings.HasPrefix(id, reserved) {
			return false
		}
	}
	namespace := strings.IndexByte(id, ':')
	if namespace <= 0 || namespace == len(id)-1 {
		return false
	}
	for _, value := range id {
		if value <= ' ' || value == 0x7f || value == '*' {
			return false
		}
	}
	return true
}

func participantTitle(title string) (string, bool) {
	if title == "" {
		return "Participant", true
	}
	if len(title) > 512 || strings.TrimSpace(title) != title {
		return "", false
	}
	return title, true
}

// ManageParticipant creates or revokes a participant node under a current
// manager grant scoped to target. A revoked participant is never recreated;
// its history and prior identifiers remain intact.
func ManageParticipant(ctx context.Context, people *store.PostgresStore, tenant, managerGrant, target, action string, participant Participant, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || clock == nil || tenant == "" || managerGrant == "" || target == "" || (action != "create" && action != "revoke") || !validParticipantID(participant.ID) {
		return nil, fmt.Errorf("participant management unavailable")
	}
	title := participant.Title
	if action == "create" {
		var ok bool
		title, ok = participantTitle(title)
		if !ok {
			return nil, fmt.Errorf("invalid participant title")
		}
	}
	now := clock()
	actor, err := scoped(ctx, tenant, "people.grant", now)
	if err != nil {
		return nil, fmt.Errorf("participant management denied")
	}
	var result *domain.Operation
	err = people.InWriteTransaction(ctx, func(call context.Context) error {
		allowed, err := CheckGrant(call, people, managerGrant, actor.Participant, "manage", target, clock())
		if err != nil || !allowed {
			return fmt.Errorf("participant manager denied")
		}
		var intent domain.Intent
		switch action {
		case "create":
			var exists bool
			err := store.Connection(call, people.DB()).QueryRowContext(call, `SELECT EXISTS(SELECT 1 FROM operations, LATERAL jsonb_array_elements(changes_json) AS c(change) WHERE c.change->>'kind'='CreateNode' AND c.change->'payload'->>'node_id'=$1)`, participant.ID).Scan(&exists)
			if err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("participant already exists")
			}
			meta := map[string]interface{}{
				"kind":               "participant",
				"tenant":             tenant,
				"status":             "active",
				"granting_authority": managerGrant,
				"recorded_by":        actor.Participant,
			}
			intent = domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": participant.ID, "title": title, "meta": meta}}
		case "revoke":
			existing, err := node(call, people, participant.ID)
			if err != nil || field(existing.Meta, "kind") != "participant" || field(existing.Meta, "tenant") != tenant || field(existing.Meta, "status") != "active" {
				return fmt.Errorf("participant unavailable")
			}
			meta := cloneMeta(existing.Meta)
			meta["status"] = "revoked"
			meta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
			meta["revoked_by"] = actor.Participant
			meta["management_authority"] = managerGrant
			intent = domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": participant.ID, "title": existing.Title, "meta": meta}}
		}
		guard := func(call context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			current := clock()
			principal, err := scoped(call, tenant, "people.grant", current)
			if err != nil || principal.Participant != actor.Participant || req.ActorID != actor.Participant || len(plan.Expanded) != 1 {
				return fmt.Errorf("participant management denied")
			}
			allowed, err := CheckGrant(call, people, managerGrant, actor.Participant, "manage", target, current)
			if err != nil || !allowed {
				return fmt.Errorf("participant management authority revoked")
			}
			expanded := plan.Expanded[0]
			meta, _ := expanded.Payload["meta"].(map[string]interface{})
			if expanded.Payload["node_id"] != participant.ID || field(meta, "kind") != "participant" || field(meta, "tenant") != tenant {
				return fmt.Errorf("participant plan denied")
			}
			if action == "create" {
				if expanded.Kind != domain.ChangeCreateNode || field(meta, "status") != "active" || expanded.Payload["title"] != title {
					return fmt.Errorf("participant plan denied")
				}
			} else if expanded.Kind != domain.ChangeAmendNode || field(meta, "status") != "revoked" {
				return fmt.Errorf("participant plan denied")
			}
			return nil
		}
		result, err = appendIntent(call, people, actor.Participant, intent, guard)
		return err
	})
	return result, err
}
