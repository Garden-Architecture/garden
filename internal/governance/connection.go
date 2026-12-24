package governance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// ErrConnectionDenied identifies a definite policy denial. Other errors mean
// that the authority could not be evaluated and must not be called denial.
var ErrConnectionDenied = errors.New("connection denied")

// Connection is an explicitly governed interaction boundary. It does not
// authenticate a participant or grant authority to perform a Ledger effect.
// This initial contract scopes a connection to a whole Ledger; finer data
// boundaries require another versioned contract, not a wildcard assumption.
type Connection struct {
	ID, Participant, TargetLedger, Purpose string
	Actions                                []string
	EffectiveFrom, EffectiveUntil          time.Time
}

func connectionActions(actions []string) bool {
	if len(actions) == 0 || len(actions) > 4 {
		return false
	}
	seen := map[string]bool{}
	for _, a := range actions {
		if seen[a] || (a != "read" && a != "plan" && a != "apply" && a != "renew") {
			return false
		}
		seen[a] = true
	}
	return true
}

func connectionLink(id string) string {
	return "link:connection:" + strings.TrimPrefix(id, "connection:")
}

// ManageConnection records issue or revocation under an independently held
// People manager grant. Issuance never creates execution or approval authority.
func ManageConnection(ctx context.Context, people *store.PostgresStore, tenant, manager, action string, c Connection, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || clock == nil || tenant == "" || manager == "" || !strings.HasPrefix(c.ID, "connection:") || len(c.ID) <= len("connection:") || len(c.ID) > 200 || c.TargetLedger == "" || (action != "issue" && action != "revoke") {
		return nil, fmt.Errorf("connection management unavailable")
	}
	now := clock()
	actor, err := scoped(ctx, tenant, "people.grant", now)
	if err != nil {
		return nil, fmt.Errorf("connection management denied")
	}
	var op *domain.Operation
	err = people.InWriteTransaction(ctx, func(call context.Context) error {
		allowed, err := CheckGrant(call, people, manager, actor.Participant, "manage", c.TargetLedger, clock())
		if err != nil || !allowed {
			return fmt.Errorf("connection manager denied")
		}
		var intents []domain.Intent
		linkID := connectionLink(c.ID)
		switch action {
		case "issue":
			if c.Participant == "" || c.Purpose == "" || len(c.Purpose) > 256 || !connectionActions(c.Actions) || !c.EffectiveFrom.Before(c.EffectiveUntil) || !c.EffectiveUntil.After(now) || c.EffectiveUntil.After(now.Add(30*24*time.Hour)) {
				return fmt.Errorf("invalid connection")
			}
			if err := requireParticipant(call, people, tenant, c.Participant); err != nil {
				return err
			}
			meta := map[string]interface{}{"kind": "trusted-connection", "tenant": tenant, "participant": c.Participant, "target_ledger": c.TargetLedger, "purpose": c.Purpose, "actions": c.Actions, "effective_from": c.EffectiveFrom.UTC().Format(time.RFC3339Nano), "effective_until": c.EffectiveUntil.UTC().Format(time.RFC3339Nano), "status": "active", "management_authority": manager, "recorded_by": actor.Participant}
			intents = []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": c.ID, "title": "Trusted Connection", "meta": meta}}, {Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": linkID, "from_node_id": c.ID, "to_node_id": c.Participant, "type": "connects-participant", "meta": map[string]interface{}{"tenant": tenant}}}}
		case "revoke":
			existing, err := node(call, people, c.ID)
			if err != nil || field(existing.Meta, "kind") != "trusted-connection" || field(existing.Meta, "tenant") != tenant || field(existing.Meta, "target_ledger") != c.TargetLedger || field(existing.Meta, "status") != "active" {
				return fmt.Errorf("connection unavailable")
			}
			meta := cloneMeta(existing.Meta)
			meta["status"] = "revoked"
			meta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
			meta["revoked_by"] = actor.Participant
			meta["management_authority"] = manager
			intents = []domain.Intent{{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": c.ID, "title": existing.Title, "meta": meta}}, {Kind: domain.IntentRetireLink, Payload: map[string]interface{}{"link_id": linkID}}}
		}
		authorize := func(current context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			principal, err := scoped(current, tenant, "people.grant", clock())
			if err != nil || principal.Participant != actor.Participant || req.ActorID != actor.Participant || len(plan.Expanded) != 2 {
				return fmt.Errorf("connection management denied")
			}
			ok, err := CheckGrant(current, people, manager, actor.Participant, "manage", c.TargetLedger, clock())
			if err != nil || !ok {
				return fmt.Errorf("connection management revoked")
			}
			n, l := plan.Expanded[0], plan.Expanded[1]
			if n.Payload["node_id"] != c.ID || l.Payload["link_id"] != linkID {
				return fmt.Errorf("connection plan denied")
			}
			if action == "issue" && (n.Kind != domain.ChangeCreateNode || l.Kind != domain.ChangeCreateLink || l.Payload["from_node_id"] != c.ID || l.Payload["to_node_id"] != c.Participant || l.Payload["type"] != "connects-participant" || !clock().Before(c.EffectiveUntil)) {
				return fmt.Errorf("connection plan denied")
			}
			if action == "revoke" && (n.Kind != domain.ChangeAmendNode || l.Kind != domain.ChangeRetireLink) {
				return fmt.Errorf("connection plan denied")
			}
			return nil
		}
		svc := service(people, authorize)
		plan, err := svc.Plan(call, kernel.PlanRequest{ActorID: actor.Participant, Intents: intents})
		if err != nil {
			return err
		}
		op, err = svc.Apply(call, kernel.ApplyRequest{ActorID: actor.Participant, PlanID: plan.ID, PlanHash: plan.Hash})
		return err
	})
	return op, err
}

// CheckConnection evaluates the current durable connection separately from
// token scopes and Garden Gate authority. Callers must still authenticate the
// principal and enforce approval and authority for consequential effects.
func CheckConnection(ctx context.Context, people *store.PostgresStore, principal auth.Principal, id, target, purpose, action string, at time.Time) (int64, error) {
	if people == nil {
		return 0, fmt.Errorf("connection authority unavailable")
	}
	if principal.Tenant == "" || principal.Participant == "" || id == "" || target == "" || purpose == "" || at.IsZero() {
		return 0, ErrConnectionDenied
	}
	var position int64
	err := store.ReadSnapshot(ctx, people.DB(), func(call context.Context) error {
		var err error
		position, err = people.ResolveAsOf(call, domain.AsOf{})
		if err != nil {
			return err
		}
		n, err := node(call, people, id)
		if errors.Is(err, store.ErrEntityNotVisible) {
			return ErrConnectionDenied
		}
		if err != nil {
			return fmt.Errorf("connection history unavailable: %w", err)
		}
		if field(n.Meta, "kind") != "trusted-connection" || field(n.Meta, "tenant") != principal.Tenant || field(n.Meta, "participant") != principal.Participant || field(n.Meta, "target_ledger") != target || field(n.Meta, "purpose") != purpose || field(n.Meta, "status") != "active" {
			return ErrConnectionDenied
		}
		from, e1 := time.Parse(time.RFC3339Nano, field(n.Meta, "effective_from"))
		until, e2 := time.Parse(time.RFC3339Nano, field(n.Meta, "effective_until"))
		if e1 != nil || e2 != nil || at.Before(from) || !at.Before(until) {
			return ErrConnectionDenied
		}
		raw, ok := n.Meta["actions"].([]interface{})
		if !ok {
			return fmt.Errorf("connection actions unavailable")
		}
		actions := make([]string, 0, len(raw))
		for _, v := range raw {
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("connection actions unavailable")
			}
			actions = append(actions, s)
		}
		if !connectionActions(actions) {
			return fmt.Errorf("connection actions unavailable")
		}
		permitted := false
		for _, a := range actions {
			if a == action {
				permitted = true
			}
		}
		if !permitted {
			return ErrConnectionDenied
		}
		participant, err := node(call, people, principal.Participant)
		if errors.Is(err, store.ErrEntityNotVisible) {
			return ErrConnectionDenied
		}
		if err != nil {
			return fmt.Errorf("participant history unavailable: %w", err)
		}
		if field(participant.Meta, "kind") != "participant" || field(participant.Meta, "tenant") != principal.Tenant || field(participant.Meta, "status") != "active" {
			return ErrConnectionDenied
		}
		tx, err := people.OpenTx(call)
		if err != nil {
			return fmt.Errorf("connection relationship unavailable")
		}
		defer tx.Rollback()
		link, err := tx.GetLink(call, connectionLink(id), position)
		if errors.Is(err, store.ErrEntityNotVisible) {
			return ErrConnectionDenied
		}
		if err != nil {
			return fmt.Errorf("connection relationship unavailable: %w", err)
		}
		if link.FromNodeID != id || link.ToNodeID != principal.Participant || link.Type != "connects-participant" {
			return ErrConnectionDenied
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return position, nil
}
