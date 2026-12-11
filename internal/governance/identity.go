package governance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

const externalIdentityBindingKind = "external-identity-binding"

// IdentityBinding is a versioned People Ledger relationship between an
// issuer-qualified external subject and a stable Garden participant. A new ID
// is used for rotation or provider migration; prior facts remain historical.
type IdentityBinding struct {
	ID             string
	Issuer         string
	Subject        string
	Participant    string
	Supersedes     string
	AllowedScopes  []string
	EffectiveFrom  time.Time
	EffectiveUntil time.Time
}

// ManageIdentityBinding issues or revokes an external identity binding under a
// current manager grant. Possession of an IdP account never grants Garden
// authority by itself.
func ManageIdentityBinding(ctx context.Context, people *store.PostgresStore, tenant, managerGrant, target, action string, binding IdentityBinding, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || clock == nil || tenant == "" || managerGrant == "" || target == "" || (action != "issue" && action != "revoke") || binding.ID == "" || !strings.HasPrefix(binding.ID, "binding:") || len(binding.ID) > 200 {
		return nil, fmt.Errorf("identity binding management unavailable")
	}
	now := clock()
	actor, err := scoped(ctx, tenant, "people.grant", now)
	if err != nil {
		return nil, fmt.Errorf("identity binding management denied")
	}
	var result *domain.Operation
	err = people.InWriteTransaction(ctx, func(c context.Context) error {
		ok, err := CheckGrant(c, people, managerGrant, actor.Participant, "manage", target, clock())
		if err != nil || !ok {
			return fmt.Errorf("identity binding manager denied")
		}
		var intents []domain.Intent
		nodes, links := map[string]bool{}, map[string]bool{}
		switch action {
		case "issue":
			scopes, err := bindingScopes(binding.AllowedScopes, target)
			if err != nil || !validBindingIdentity(binding) || !binding.EffectiveFrom.Before(binding.EffectiveUntil) || !binding.EffectiveUntil.After(now) || binding.EffectiveUntil.After(now.Add(30*24*time.Hour)) {
				return fmt.Errorf("invalid identity binding")
			}
			if err := requireParticipant(c, people, tenant, binding.Participant); err != nil {
				return err
			}
			active, err := activeBindingIDs(c, people, tenant, target, binding.Issuer, binding.Subject)
			if err != nil {
				return err
			}
			if binding.Supersedes != "" {
				if binding.Supersedes == binding.ID {
					return fmt.Errorf("identity binding cannot supersede itself")
				}
				old, err := node(c, people, binding.Supersedes)
				if err != nil || !isActiveBinding(old, tenant, target, binding.Participant) {
					return fmt.Errorf("superseded identity binding unavailable")
				}
				oldIssuer, oldSubject := field(old.Meta, "issuer"), field(old.Meta, "subject")
				if oldIssuer == "" || oldSubject == "" {
					return fmt.Errorf("superseded identity binding unavailable")
				}
				oldActive, err := activeBindingIDs(c, people, tenant, target, oldIssuer, oldSubject)
				if err != nil || len(oldActive) != 1 || oldActive[0] != binding.Supersedes {
					return fmt.Errorf("superseded identity binding is ambiguous")
				}
				for _, id := range active {
					if id != binding.Supersedes {
						return fmt.Errorf("identity binding is ambiguous")
					}
				}
				oldMeta := cloneMeta(old.Meta)
				oldMeta["status"] = "superseded"
				oldMeta["superseded_by"] = binding.ID
				oldMeta["superseded_at"] = now.UTC().Format(time.RFC3339Nano)
				oldMeta["management_authority"] = managerGrant
				intents = append(intents, domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": old.ID, "title": old.Title, "meta": oldMeta}})
				oldLink := bindingLinkID(old.ID)
				intents = append(intents, domain.Intent{Kind: domain.IntentRetireLink, Payload: map[string]interface{}{"link_id": oldLink}})
				nodes[old.ID] = true
				links[oldLink] = true
			} else if len(active) != 0 {
				return fmt.Errorf("identity binding is already active")
			}
			meta := map[string]interface{}{
				"kind":               externalIdentityBindingKind,
				"tenant":             tenant,
				"issuer":             binding.Issuer,
				"subject":            binding.Subject,
				"participant":        binding.Participant,
				"target_ledger":      target,
				"allowed_scopes":     scopes,
				"effective_from":     binding.EffectiveFrom.UTC().Format(time.RFC3339Nano),
				"effective_until":    binding.EffectiveUntil.UTC().Format(time.RFC3339Nano),
				"status":             "active",
				"granting_authority": managerGrant,
				"recorded_by":        actor.Participant,
			}
			if binding.Supersedes != "" {
				meta["supersedes"] = binding.Supersedes
			}
			intents = append(intents, domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": binding.ID, "title": "External identity binding", "meta": meta}})
			linkID := bindingLinkID(binding.ID)
			intents = append(intents, domain.Intent{Kind: domain.IntentCreateLink, Payload: map[string]interface{}{"link_id": linkID, "from_node_id": binding.ID, "to_node_id": binding.Participant, "type": "identifies", "meta": map[string]interface{}{"tenant": tenant}}})
			nodes[binding.ID] = true
			links[linkID] = true
		case "revoke":
			current, err := node(c, people, binding.ID)
			if err != nil || !isActiveBinding(current, tenant, target, "") {
				return fmt.Errorf("identity binding unavailable")
			}
			meta := cloneMeta(current.Meta)
			meta["status"] = "revoked"
			meta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
			meta["revoked_by"] = actor.Participant
			meta["management_authority"] = managerGrant
			linkID := bindingLinkID(binding.ID)
			intents = append(intents, domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": current.ID, "title": current.Title, "meta": meta}})
			intents = append(intents, domain.Intent{Kind: domain.IntentRetireLink, Payload: map[string]interface{}{"link_id": linkID}})
			nodes[current.ID] = true
			links[linkID] = true
		}
		guard := func(call context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			current := clock()
			p, err := scoped(call, tenant, "people.grant", current)
			if err != nil || p.Participant != actor.Participant || req.ActorID != actor.Participant {
				return fmt.Errorf("identity binding management denied")
			}
			ok, err := CheckGrant(call, people, managerGrant, actor.Participant, "manage", target, current)
			if err != nil || !ok || len(plan.Expanded) != len(nodes)+len(links) {
				return fmt.Errorf("identity binding authority revoked")
			}
			seenNodes, seenLinks := map[string]bool{}, map[string]bool{}
			for _, change := range plan.Expanded {
				switch change.Kind {
				case domain.ChangeCreateNode, domain.ChangeAmendNode:
					id, _ := change.Payload["node_id"].(string)
					if !nodes[id] || seenNodes[id] {
						return fmt.Errorf("identity binding plan scope denied")
					}
					seenNodes[id] = true
				case domain.ChangeCreateLink:
					id, _ := change.Payload["link_id"].(string)
					from, _ := change.Payload["from_node_id"].(string)
					to, _ := change.Payload["to_node_id"].(string)
					kind, _ := change.Payload["type"].(string)
					if !links[id] || seenLinks[id] || from != binding.ID || to != binding.Participant || kind != "identifies" {
						return fmt.Errorf("identity binding link scope denied")
					}
					seenLinks[id] = true
				case domain.ChangeRetireLink:
					id, _ := change.Payload["link_id"].(string)
					if !links[id] || seenLinks[id] {
						return fmt.Errorf("identity binding plan scope denied")
					}
					seenLinks[id] = true
				default:
					return fmt.Errorf("identity binding plan scope denied")
				}
			}
			if len(seenNodes) != len(nodes) || len(seenLinks) != len(links) {
				return fmt.Errorf("identity binding plan incomplete")
			}
			return nil
		}
		svc := service(people, guard)
		plan, err := svc.Plan(c, kernel.PlanRequest{ActorID: actor.Participant, Intents: intents})
		if err != nil {
			return err
		}
		result, err = svc.Apply(c, kernel.ApplyRequest{ActorID: actor.Participant, PlanID: plan.ID, PlanHash: plan.Hash})
		return err
	})
	return result, err
}

func validBindingIdentity(binding IdentityBinding) bool {
	if binding.Issuer == "" || len(binding.Issuer) > 2048 || binding.Subject == "" || len(binding.Subject) > 512 || binding.Participant == "" {
		return false
	}
	issuer, err := url.Parse(binding.Issuer)
	if err != nil || issuer.Host == "" || issuer.User != nil || issuer.Fragment != "" || issuer.RawQuery != "" {
		return false
	}
	return issuer.Scheme == "https" || (issuer.Scheme == "http" && loopbackHost(issuer.Hostname()))
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func bindingScopes(scopes []string, target string) ([]string, error) {
	if len(scopes) == 0 || len(scopes) > 64 {
		return nil, fmt.Errorf("identity binding scopes required")
	}
	seen := map[string]bool{}
	result := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if seen[scope] || (scope != "ledger.plan" && scope != "ledger.apply" && scope != "ledger.read:"+target && scope != "ledger.audit-identities:"+target && scope != "ledger.stage-material:"+target) {
			return nil, fmt.Errorf("identity binding scope outside target")
		}
		seen[scope] = true
		result = append(result, scope)
	}
	return result, nil
}

func bindingLinkID(id string) string {
	return "link:" + strings.TrimPrefix(id, "binding:") + ":participant"
}

func cloneMeta(meta map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(meta)+2)
	for key, value := range meta {
		result[key] = value
	}
	return result
}

func requireParticipant(ctx context.Context, people *store.PostgresStore, tenant, participant string) error {
	n, err := node(ctx, people, participant)
	if err != nil || field(n.Meta, "kind") != "participant" || field(n.Meta, "tenant") != tenant || field(n.Meta, "status") != "active" {
		return fmt.Errorf("participant unavailable")
	}
	return nil
}

func isActiveBinding(n *domain.Node, tenant, target, participant string) bool {
	return n != nil && field(n.Meta, "kind") == externalIdentityBindingKind && field(n.Meta, "status") == "active" && field(n.Meta, "tenant") == tenant && field(n.Meta, "target_ledger") == target && (participant == "" || field(n.Meta, "participant") == participant)
}

func activeBindingIDs(ctx context.Context, people *store.PostgresStore, tenant, target, issuer, subject string) ([]string, error) {
	rows, err := store.Connection(ctx, people.DB()).QueryContext(ctx, `SELECT node_id FROM nodes WHERE retired_seq IS NULL AND meta_json->>'kind'=$1 AND meta_json->>'tenant'=$2 AND meta_json->>'target_ledger'=$3 AND meta_json->>'issuer'=$4 AND meta_json->>'subject'=$5 AND meta_json->>'status'='active' ORDER BY created_seq`, externalIdentityBindingKind, tenant, target, issuer, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

// ResolveIdentityBinding returns exactly one current binding for an
// issuer-qualified subject. Ambiguity fails closed; it never selects an account
// by email or display name.
func ResolveIdentityBinding(ctx context.Context, people *store.PostgresStore, tenant, issuer, subject, target string, at time.Time) (auth.ExternalIdentity, error) {
	if people == nil || tenant == "" || issuer == "" || subject == "" || target == "" || at.IsZero() {
		return auth.ExternalIdentity{}, fmt.Errorf("%w: identity source", auth.ErrAuthenticationUnavailable)
	}
	var result auth.ExternalIdentity
	err := store.ReadSnapshot(ctx, people.DB(), func(call context.Context) error {
		position, err := people.ResolveAsOf(call, domain.AsOf{})
		if err != nil {
			return err
		}
		// Candidate identities come from immutable creation events; current
		// state and relationships are reconstructed at one recorded position.
		rows, err := store.Connection(call, people.DB()).QueryContext(call, `SELECT DISTINCT change->'payload'->>'node_id' FROM operations, LATERAL jsonb_array_elements(changes_json) AS c(change) WHERE seq <= $1 AND change->>'kind'='CreateNode' AND change->'payload'->'meta'->>'kind'=$2 AND change->'payload'->'meta'->>'tenant'=$3 AND change->'payload'->'meta'->>'target_ledger'=$4 AND change->'payload'->'meta'->>'issuer'=$5 AND change->'payload'->'meta'->>'subject'=$6`, position, externalIdentityBindingKind, tenant, target, issuer, subject)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		tx, err := people.OpenTx(call)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var selected *domain.Node
		for _, id := range ids {
			n, err := tx.GetNode(call, id, position)
			if errors.Is(err, store.ErrEntityNotVisible) {
				continue
			}
			if err != nil {
				return err
			}
			if field(n.Meta, "kind") != externalIdentityBindingKind || field(n.Meta, "tenant") != tenant || field(n.Meta, "target_ledger") != target || field(n.Meta, "issuer") != issuer || field(n.Meta, "subject") != subject || field(n.Meta, "status") != "active" {
				continue
			}
			if selected != nil {
				return auth.ErrIdentityBindingDenied
			}
			selected = n
		}
		if selected == nil {
			return auth.ErrIdentityBindingDenied
		}
		// Projections are never authority. Treat a disagreement as unavailable
		// so corrupted or forged rows cannot change which identity is accepted.
		active, err := activeBindingIDs(call, people, tenant, target, issuer, subject)
		if err != nil || len(active) != 1 || active[0] != selected.ID {
			return fmt.Errorf("identity projection disagrees with history")
		}
		projectionMatches := func(n *domain.Node) error {
			metadata, err := json.Marshal(n.Meta)
			if err != nil {
				return err
			}
			var match bool
			err = store.Connection(call, people.DB()).QueryRowContext(call, `SELECT EXISTS(SELECT 1 FROM nodes WHERE node_id=$1 AND retired_seq IS NULL AND title=$2 AND meta_json=$3::jsonb)`, n.ID, n.Title, string(metadata)).Scan(&match)
			if err != nil {
				return err
			}
			if !match {
				return fmt.Errorf("identity projection disagrees with history")
			}
			return nil
		}
		if err := projectionMatches(selected); err != nil {
			return err
		}
		from, e1 := time.Parse(time.RFC3339Nano, field(selected.Meta, "effective_from"))
		until, e2 := time.Parse(time.RFC3339Nano, field(selected.Meta, "effective_until"))
		scopes, e3 := rawBindingScopes(selected.Meta)
		if e1 != nil || e2 != nil || e3 != nil {
			return fmt.Errorf("invalid identity history")
		}
		if at.Before(from) || !at.Before(until) || !from.Before(until) {
			return auth.ErrIdentityBindingDenied
		}
		participant := field(selected.Meta, "participant")
		if participant == "" {
			return fmt.Errorf("invalid identity participant")
		}
		p, err := tx.GetNode(call, participant, position)
		if errors.Is(err, store.ErrEntityNotVisible) {
			return auth.ErrIdentityBindingDenied
		}
		if err != nil {
			return err
		}
		if field(p.Meta, "kind") != "participant" || field(p.Meta, "tenant") != tenant || field(p.Meta, "status") != "active" {
			return auth.ErrIdentityBindingDenied
		}
		if err := projectionMatches(p); err != nil {
			return err
		}
		link, err := tx.GetLink(call, bindingLinkID(selected.ID), position)
		if errors.Is(err, store.ErrEntityNotVisible) {
			return auth.ErrIdentityBindingDenied
		}
		if err != nil {
			return err
		}
		if link.FromNodeID != selected.ID || link.ToNodeID != participant || link.Type != "identifies" || field(link.Meta, "tenant") != tenant {
			return auth.ErrIdentityBindingDenied
		}
		metadata, err := json.Marshal(link.Meta)
		if err != nil {
			return err
		}
		var linked bool
		err = store.Connection(call, people.DB()).QueryRowContext(call, `SELECT EXISTS(SELECT 1 FROM links WHERE link_id=$1 AND from_node_id=$2 AND to_node_id=$3 AND type=$4 AND retired_seq IS NULL AND meta_json=$5::jsonb)`, link.ID, link.FromNodeID, link.ToNodeID, link.Type, string(metadata)).Scan(&linked)
		if err != nil {
			return err
		}
		if !linked {
			return fmt.Errorf("identity relationship projection disagrees with history")
		}
		result = auth.ExternalIdentity{BindingID: selected.ID, Participant: participant, Tenant: tenant, AllowedScopes: scopes, EffectiveFrom: from, EffectiveUntil: until}
		return nil
	})
	if errors.Is(err, auth.ErrIdentityBindingDenied) {
		return auth.ExternalIdentity{}, auth.ErrIdentityBindingDenied
	}
	if err != nil {
		return auth.ExternalIdentity{}, fmt.Errorf("%w: identity history", auth.ErrAuthenticationUnavailable)
	}
	return result, nil
}

func rawBindingScopes(meta map[string]interface{}) ([]string, error) {
	raw, ok := meta["allowed_scopes"].([]interface{})
	if !ok || len(raw) == 0 {
		return nil, fmt.Errorf("identity binding scopes unavailable")
	}
	result := make([]string, 0, len(raw))
	for _, value := range raw {
		scope, ok := value.(string)
		if !ok || scope == "" {
			return nil, fmt.Errorf("invalid identity binding scope")
		}
		result = append(result, scope)
	}
	return result, nil
}

func checkExternalIdentityNode(ctx context.Context, people *store.PostgresStore, n *domain.Node, p auth.Principal, target string, at time.Time) error {
	if n == nil || field(n.Meta, "kind") != externalIdentityBindingKind || field(n.Meta, "status") != "active" || field(n.Meta, "tenant") != p.Tenant || field(n.Meta, "target_ledger") != target || field(n.Meta, "issuer") != p.Issuer || field(n.Meta, "subject") != p.Subject || field(n.Meta, "participant") != p.Participant || p.Audience == "" {
		return fmt.Errorf("identity binding denied")
	}
	resolved, err := ResolveIdentityBinding(ctx, people, p.Tenant, p.Issuer, p.Subject, target, at)
	if err != nil || resolved.BindingID != n.ID || resolved.Participant != p.Participant {
		return fmt.Errorf("identity binding ambiguous or unavailable")
	}
	scopes, err := rawBindingScopes(n.Meta)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, scope := range scopes {
		allowed[scope] = true
	}
	for _, scope := range p.Scopes {
		if !allowed[scope] {
			return fmt.Errorf("identity binding scope denied")
		}
	}
	from, e1 := time.Parse(time.RFC3339Nano, field(n.Meta, "effective_from"))
	until, e2 := time.Parse(time.RFC3339Nano, field(n.Meta, "effective_until"))
	if e1 != nil || e2 != nil || at.Before(from) || !at.Before(until) || p.IssuedAt > at.Unix() || p.ExpiresAt <= at.Unix() || p.ExpiresAt <= p.IssuedAt || p.IssuedAt < from.Unix() || p.ExpiresAt > until.Unix() {
		return fmt.Errorf("identity binding expired or outside its validity period")
	}
	return nil
}
