package governance

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// Credential is a revocable People Ledger binding for an issuer-signed token.
// A new credential ID is issued on renewal; prior facts remain historical.
type Credential struct {
	ID, Subject, Participant, Issuer, Audience string
	AllowedScopes                              []string
	ParticipantPublicKey                       string
	EffectiveFrom, EffectiveUntil              time.Time
}

// ManageCredential records issuance or revocation under a current, scoped
// manager grant. Private signing keys are not stored in the Ledger.
func ManageCredential(ctx context.Context, people *store.PostgresStore, tenant, managerGrant, target, action string, credential Credential, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || clock == nil || credential.ID == "" || target == "" || (action != "issue" && action != "revoke") {
		return nil, fmt.Errorf("credential management unavailable")
	}
	now := clock()
	actor, err := scoped(ctx, tenant, "people.grant", now)
	if err != nil {
		return nil, fmt.Errorf("credential management denied")
	}
	var result *domain.Operation
	err = people.InWriteTransaction(ctx, func(c context.Context) error {
		ok, err := CheckGrant(c, people, managerGrant, actor.Participant, "manage", target, clock())
		if err != nil || !ok {
			return fmt.Errorf("credential manager denied")
		}
		var intent domain.Intent
		if action == "issue" {
			if credential.Subject == "" || credential.Participant == "" || credential.Issuer == "" || credential.Audience == "" || !credential.EffectiveFrom.Before(credential.EffectiveUntil) || !credential.EffectiveUntil.After(now) || credential.EffectiveUntil.After(now.Add(30*24*time.Hour)) {
				return fmt.Errorf("invalid credential binding")
			}
			if len(credential.AllowedScopes) == 0 {
				return fmt.Errorf("credential scopes required")
			}
			seen := map[string]bool{}
			for _, scope := range credential.AllowedScopes {
				if seen[scope] || (scope != "ledger.plan" && scope != "ledger.apply" && scope != "ledger.read:"+target && scope != "ledger.audit-identities:"+target && scope != "ledger.stage-material:"+target) {
					return fmt.Errorf("credential scope outside target")
				}
				seen[scope] = true
			}
			meta := map[string]interface{}{"kind": "participant-credential", "tenant": tenant, "subject": credential.Subject, "participant": credential.Participant, "issuer": credential.Issuer, "audience": credential.Audience, "target_ledger": target, "allowed_scopes": credential.AllowedScopes, "effective_from": credential.EffectiveFrom.UTC().Format(time.RFC3339Nano), "effective_until": credential.EffectiveUntil.UTC().Format(time.RFC3339Nano), "status": "active", "granting_authority": managerGrant, "recorded_by": actor.Participant}
			if credential.ParticipantPublicKey != "" {
				decoded, e := base64.StdEncoding.DecodeString(credential.ParticipantPublicKey)
				if e != nil || len(decoded) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(decoded) != credential.ParticipantPublicKey {
					return fmt.Errorf("invalid participant public key")
				}
				meta["participant_public_key"] = credential.ParticipantPublicKey
			}
			intent = domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": credential.ID, "title": "Participant credential", "meta": meta}}
		} else {
			n, err := node(c, people, credential.ID)
			if err != nil || field(n.Meta, "kind") != "participant-credential" || field(n.Meta, "tenant") != tenant || field(n.Meta, "target_ledger") != target || field(n.Meta, "status") != "active" {
				return fmt.Errorf("credential unavailable")
			}
			n.Meta["status"] = "revoked"
			n.Meta["revoked_at"] = now.UTC().Format(time.RFC3339Nano)
			n.Meta["revoked_by"] = actor.Participant
			n.Meta["management_authority"] = managerGrant
			intent = domain.Intent{Kind: domain.IntentAmendNode, Payload: map[string]interface{}{"node_id": credential.ID, "title": n.Title, "meta": n.Meta}}
		}
		guard := func(call context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			current := clock()
			p, err := scoped(call, tenant, "people.grant", current)
			if err != nil || p.Participant != actor.Participant || req.ActorID != actor.Participant || len(plan.Expanded) != 1 || plan.Expanded[0].Payload["node_id"] != credential.ID {
				return fmt.Errorf("credential management denied")
			}
			if action == "issue" && !current.Before(credential.EffectiveUntil) {
				return fmt.Errorf("credential expired before issue")
			}
			ok, err := CheckGrant(call, people, managerGrant, actor.Participant, "manage", target, current)
			if err != nil || !ok {
				return fmt.Errorf("credential management authority revoked")
			}
			return nil
		}
		result, err = appendIntent(c, people, actor.Participant, intent, guard)
		return err
	})
	return result, err
}

// ParticipantPublicKey resolves only a current, fully matching People Ledger
// binding. Possession of this key authenticates; it does not grant authority.
func ParticipantPublicKey(ctx context.Context, people *store.PostgresStore, p auth.Principal, target string, at time.Time) (ed25519.PublicKey, error) {
	if err := CheckCredential(ctx, people, p, target, at); err != nil {
		return nil, err
	}
	n, err := node(ctx, people, p.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("participant binding unavailable")
	}
	decoded, err := base64.StdEncoding.DecodeString(field(n.Meta, "participant_public_key"))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("participant key unavailable")
	}
	return ed25519.PublicKey(decoded), nil
}

// CheckCredential derives current validity from authoritative People history.
func CheckCredential(ctx context.Context, people *store.PostgresStore, p auth.Principal, target string, at time.Time) error {
	if people == nil || p.CredentialID == "" || target == "" || at.IsZero() {
		return fmt.Errorf("credential unavailable")
	}
	return store.ReadSnapshot(ctx, people.DB(), func(call context.Context) error {
		return checkCredentialSnapshot(call, people, p, target, at)
	})
}

func checkCredentialSnapshot(ctx context.Context, people *store.PostgresStore, p auth.Principal, target string, at time.Time) error {
	n, err := node(ctx, people, p.CredentialID)
	if err != nil {
		return fmt.Errorf("credential unavailable")
	}
	m := n.Meta
	if field(m, "kind") == externalIdentityBindingKind {
		return checkExternalIdentityNode(ctx, people, n, p, target, at)
	}
	if field(m, "kind") != "participant-credential" || field(m, "status") != "active" || field(m, "tenant") != p.Tenant || field(m, "target_ledger") != target || field(m, "subject") != p.Subject || field(m, "participant") != p.Participant || field(m, "issuer") != p.Issuer || field(m, "audience") != p.Audience {
		return fmt.Errorf("credential denied")
	}
	rawScopes, ok := m["allowed_scopes"].([]interface{})
	if !ok || len(rawScopes) == 0 {
		return fmt.Errorf("credential scopes unavailable")
	}
	allowed := map[string]bool{}
	for _, value := range rawScopes {
		scope, ok := value.(string)
		if !ok || scope == "" {
			return fmt.Errorf("invalid credential scope")
		}
		allowed[scope] = true
	}
	for _, scope := range p.Scopes {
		if !allowed[scope] {
			return fmt.Errorf("credential scope denied")
		}
	}
	from, e1 := time.Parse(time.RFC3339Nano, field(m, "effective_from"))
	until, e2 := time.Parse(time.RFC3339Nano, field(m, "effective_until"))
	if e1 != nil || e2 != nil || at.Before(from) || !at.Before(until) || p.IssuedAt > at.Unix() || p.ExpiresAt <= at.Unix() || p.ExpiresAt <= p.IssuedAt || p.IssuedAt < from.Unix() || p.ExpiresAt > until.Unix() {
		return fmt.Errorf("credential expired or outside binding")
	}
	return nil
}
