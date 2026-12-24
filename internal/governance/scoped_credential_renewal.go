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

// ScopedCredentialRenewalPolicyVersion permits a participant to replace one
// currently valid, observation-only credential under a standing People grant.
// It does not extend, amend or delegate the underlying disclosure authority.
const ScopedCredentialRenewalPolicyVersion = "garden.people.scoped-credential-renewal.v1"

func validScopedRenewalGrant(g Grant) bool {
	valid := func(s string) bool { return s != "" && s != "*" && len(s) <= 512 && strings.TrimSpace(s) == s }
	scope := "ledger.observe-product:product"
	if g.TargetLedger == "organisation" {
		scope = "ledger.observe-entity:organisation"
	} else if g.TargetLedger != "product" {
		return false
	}
	return valid(g.Subject) && g.TargetResource == g.Subject && valid(g.Purpose) && len(g.Purpose) <= 256 && g.PolicyVersion == ScopedCredentialRenewalPolicyVersion && len(g.AllowedResources) == 1 && valid(g.AllowedResources[0]) && len(g.AllowedIncrements) == 1 && g.AllowedIncrements[0] == scope && len(g.DescriptionEdits) == 0
}

// RenewScopedCredential copies an existing credential's identity, scope and
// public key; only its new ID and bounded validity are selected by the caller.
// Authority and the renewal-specific Trusted Connection are rechecked inside
// the same People Ledger write transaction at the effect boundary.
func RenewScopedCredential(ctx context.Context, people *store.PostgresStore, tenant, target, renewalGrant, connection, newID string, until time.Time, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || tenant == "" || renewalGrant == "" || connection == "" || !strings.HasPrefix(newID, "credential:") || len(newID) > 200 || clock == nil || until.IsZero() {
		return nil, fmt.Errorf("scoped renewal unavailable")
	}
	scope := "ledger.observe-product:product"
	if target == "organisation" {
		scope = "ledger.observe-entity:organisation"
	} else if target != "product" {
		return nil, fmt.Errorf("scoped renewal unavailable")
	}
	actor, err := scoped(ctx, tenant, scope, clock())
	if err != nil || actor.CredentialID == "" || actor.CredentialID == newID || len(actor.Scopes) != 1 || actor.Scopes[0] != scope {
		return nil, fmt.Errorf("scoped renewal denied")
	}
	var result *domain.Operation
	err = people.InWriteTransaction(ctx, func(c context.Context) error {
		check := func(call context.Context, now time.Time) (map[string]interface{}, string, error) {
			var peopleTenant, peopleLedger string
			if err := store.Connection(call, people.DB()).QueryRowContext(call, `SELECT tenant_id, ledger_id FROM garden_genesis WHERE singleton=true`).Scan(&peopleTenant, &peopleLedger); err != nil || peopleTenant != tenant || peopleLedger != "people" {
				return nil, "", fmt.Errorf("People authority unavailable")
			}
			p, e := scoped(call, tenant, scope, now)
			if e != nil || p.Participant != actor.Participant || p.CredentialID != actor.CredentialID || len(p.Scopes) != 1 || p.Scopes[0] != scope || CheckCredential(call, people, p, target, now) != nil {
				return nil, "", fmt.Errorf("current credential unavailable")
			}
			old, e := node(call, people, p.CredentialID)
			if e != nil || old == nil || field(old.Meta, "kind") != "participant-credential" || field(old.Meta, "status") != "active" {
				return nil, "", fmt.Errorf("current credential unavailable")
			}
			rawScopes, ok := old.Meta["allowed_scopes"].([]interface{})
			if !ok || len(rawScopes) != 1 || rawScopes[0] != scope {
				return nil, "", fmt.Errorf("credential scope unavailable")
			}
			position, e := people.ResolveAsOf(call, domain.AsOf{})
			if e != nil {
				return nil, "", e
			}
			ok, e = checkGrantAt(call, people, renewalGrant, p.Participant, "renew-scoped-credential", target, position, now)
			if e != nil || !ok {
				return nil, "", fmt.Errorf("renewal authority unavailable")
			}
			r, e := node(call, people, renewalGrant)
			if e != nil || r == nil {
				return nil, "", fmt.Errorf("renewal authority unavailable")
			}
			if _, present := r.Meta["description_edits"]; present {
				return nil, "", fmt.Errorf("renewal authority unavailable")
			}
			resources, ok := r.Meta["allowed_resources"].([]interface{})
			increments, ok2 := r.Meta["allowed_increments"].([]interface{})
			if !ok || !ok2 || len(resources) != 1 || len(increments) != 1 {
				return nil, "", fmt.Errorf("renewal authority unavailable")
			}
			authority, ok := resources[0].(string)
			increment, ok2 := increments[0].(string)
			if !ok || !ok2 {
				return nil, "", fmt.Errorf("renewal authority unavailable")
			}
			g := Grant{Subject: p.Participant, TargetLedger: target, TargetResource: field(r.Meta, "target_resource"), Purpose: field(r.Meta, "purpose"), PolicyVersion: field(r.Meta, "policy_version"), AllowedResources: []string{authority}, AllowedIncrements: []string{increment}}
			if !validScopedRenewalGrant(g) {
				return nil, "", fmt.Errorf("renewal authority unavailable")
			}
			a, e := node(call, people, authority)
			if e != nil || a == nil {
				return nil, "", fmt.Errorf("disclosure authority unavailable")
			}
			resource := field(a.Meta, "target_resource")
			if target == "product" {
				_, e = ResolveProductObservationGrant(call, people, authority, p.Participant, resource, g.Purpose, now)
			} else {
				_, e = ResolveOrganisationEntityObservationGrant(call, people, authority, p.Participant, resource, g.Purpose, now)
			}
			if e != nil {
				return nil, "", fmt.Errorf("disclosure authority unavailable")
			}
			if _, e = CheckConnection(call, people, p, connection, target, g.Purpose, "renew", now); e != nil {
				return nil, "", fmt.Errorf("renewal connection unavailable")
			}
			cn, e := node(call, people, connection)
			if e != nil || cn == nil {
				return nil, "", fmt.Errorf("renewal connection unavailable")
			}
			rUntil, e1 := time.Parse(time.RFC3339Nano, field(r.Meta, "effective_until"))
			aUntil, e2 := time.Parse(time.RFC3339Nano, field(a.Meta, "effective_until"))
			cUntil, e3 := time.Parse(time.RFC3339Nano, field(cn.Meta, "effective_until"))
			if e1 != nil || e2 != nil || e3 != nil || !until.After(now) || until.After(now.Add(30*24*time.Hour)) || until.After(rUntil) || until.After(aUntil) || until.After(cUntil) {
				return nil, "", fmt.Errorf("renewal exceeds authority")
			}
			return old.Meta, authority, nil
		}
		now := clock().UTC()
		old, authority, e := check(c, now)
		if e != nil {
			return e
		}
		meta := map[string]interface{}{"kind": "participant-credential", "tenant": tenant, "subject": field(old, "subject"), "participant": actor.Participant, "issuer": field(old, "issuer"), "audience": field(old, "audience"), "target_ledger": target, "allowed_scopes": []string{scope}, "effective_from": now.Format(time.RFC3339Nano), "effective_until": until.UTC().Format(time.RFC3339Nano), "status": "active", "renewed_from": actor.CredentialID, "renewal_grant": renewalGrant, "disclosure_authority": authority, "policy_version": ScopedCredentialRenewalPolicyVersion, "recorded_by": actor.Participant}
		if key := field(old, "participant_public_key"); key != "" {
			meta["participant_public_key"] = key
		}
		if algorithm := field(old, "participant_key_algorithm"); algorithm != "" {
			meta["participant_key_algorithm"] = algorithm
		}
		if fingerprint := field(old, "participant_key_fingerprint"); fingerprint != "" {
			meta["participant_key_fingerprint"] = fingerprint
		}
		intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": newID, "title": "Participant credential", "meta": meta}}
		guard := func(call context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			if req.ActorID != actor.Participant || len(plan.Expanded) != 1 || plan.Expanded[0].Kind != domain.ChangeCreateNode || plan.Expanded[0].Payload["node_id"] != newID {
				return fmt.Errorf("renewal plan denied")
			}
			_, currentAuthority, err := check(call, clock().UTC())
			if err != nil || currentAuthority != authority {
				return fmt.Errorf("renewal authority changed")
			}
			return nil
		}
		result, e = appendIntent(c, people, actor.Participant, intent, guard)
		return e
	})
	return result, err
}
