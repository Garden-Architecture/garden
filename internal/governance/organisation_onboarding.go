package governance

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

// OrganisationOnboarding is an exact, separately signed owner authorisation.
// It only creates the first Organisation manager, never general People or
// Product authority. The authenticated request and signature are both required.
type OrganisationOnboarding struct {
	Version        string    `json:"version"`
	Tenant         string    `json:"tenant"`
	PeopleLedger   string    `json:"people_ledger"`
	Owner          string    `json:"owner"`
	Target         string    `json:"target"`
	ManagerGrant   string    `json:"manager_grant"`
	RequestID      string    `json:"request_id"`
	IssuedAt       time.Time `json:"issued_at"`
	RequestExpires time.Time `json:"request_expires"`
	ManagerExpires time.Time `json:"manager_expires"`
}

// OrganisationOnboardingMessage returns the exact domain-separated bytes that
// an owner signs. It is not itself an approval or a Ledger effect.
func OrganisationOnboardingMessage(r OrganisationOnboarding) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte("garden.organisation-onboarding.v1\x00"), b...), nil
}

// Verify both the founding metadata and its authoritative owner operation;
// mutable genesis metadata alone must not establish onboarding authority.
func recordedOrganisationOwner(ctx context.Context, people *store.PostgresStore, tenant, owner string) error {
	var valid bool
	err := store.Connection(ctx, people.DB()).QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM garden_genesis g JOIN operations o ON o.op_id=g.genesis_operation_id CROSS JOIN LATERAL jsonb_array_elements(o.changes_json) c(change) WHERE g.singleton=true AND g.tenant_id=$1 AND g.ledger_id='people' AND g.owner_id=$2 AND o.actor_id=$2 AND change->>'kind'='CreateNode' AND change->'payload'->>'node_id'=$2 AND change->'payload'->'meta'->>'kind'='genesis-owner' AND change->'payload'->'meta'->>'tenant_id'=$1 AND change->'payload'->'meta'->>'ledger_id'='people')`, tenant, owner).Scan(&valid)
	if err != nil || !valid {
		return fmt.Errorf("recorded owner unavailable")
	}
	return nil
}

// OnboardOrganisationManager records an initial manager through the ordinary
// People Ledger Kernel. All checks, including absence of a previous manager,
// are rechecked under the serialised writer transaction and at effect time.
func OnboardOrganisationManager(ctx context.Context, people *store.PostgresStore, tenant string, public ed25519.PublicKey, request OrganisationOnboarding, signature string, clock func() time.Time) (*domain.Operation, error) {
	if people == nil || clock == nil || len(public) != ed25519.PublicKeySize || tenant == "" {
		return nil, fmt.Errorf("onboarding unavailable")
	}
	now := clock().UTC()
	actor, err := scoped(ctx, tenant, "people.grant", now)
	if err != nil {
		return nil, fmt.Errorf("onboarding denied")
	}
	if request.Version != "1" || request.Tenant != tenant || request.PeopleLedger != "people" || request.Target != "organisation" || request.Owner != actor.Participant || len(request.ManagerGrant) <= len("grant:") || len(request.ManagerGrant) > 200 || !strings.HasPrefix(request.ManagerGrant, "grant:") || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(request.RequestID) {
		return nil, fmt.Errorf("invalid onboarding scope")
	}
	if request.IssuedAt.IsZero() || request.IssuedAt.After(now) || request.IssuedAt.Before(now.Add(-15*time.Minute)) || !now.Before(request.RequestExpires) || request.RequestExpires.After(request.IssuedAt.Add(15*time.Minute)) || !request.ManagerExpires.After(now) || request.ManagerExpires.After(now.Add(30*24*time.Hour)) {
		return nil, fmt.Errorf("invalid onboarding validity")
	}
	message, err := OrganisationOnboardingMessage(request)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != signature || !ed25519.Verify(public, message, sig) {
		return nil, fmt.Errorf("invalid owner authorisation")
	}
	fingerprint := sha256.Sum256(public)
	verify := func(call context.Context) error {
		current := clock().UTC()
		p, e := scoped(call, tenant, "people.grant", current)
		if e != nil || p.Participant != request.Owner || !current.Before(request.RequestExpires) || !current.Before(request.ManagerExpires) {
			return fmt.Errorf("onboarding authority expired")
		}
		if e = recordedOrganisationOwner(call, people, tenant, request.Owner); e != nil {
			return e
		}
		var exists bool
		e = store.Connection(call, people.DB()).QueryRowContext(call, `SELECT EXISTS(SELECT 1 FROM operations, LATERAL jsonb_array_elements(changes_json) c(change) WHERE change->>'kind'='CreateNode' AND change->'payload'->'meta'->>'kind'='authority-grant' AND change->'payload'->'meta'->>'target_ledger'='organisation')`).Scan(&exists)
		if e != nil || exists {
			return fmt.Errorf("Organisation management already established or unavailable")
		}
		return nil
	}
	var result *domain.Operation
	err = people.InWriteTransaction(ctx, func(call context.Context) error {
		if e := verify(call); e != nil {
			return e
		}
		meta := map[string]interface{}{"kind": "authority-grant", "subject": request.Owner, "permission": "manage", "target_ledger": "organisation", "effective_from": now.Format(time.RFC3339Nano), "effective_until": request.ManagerExpires.UTC().Format(time.RFC3339Nano), "status": "active", "grantor": request.Owner, "policy_version": "garden.organisation-onboarding.v1", "owner_authorisation": request, "owner_signature": signature, "owner_key_sha256": hex.EncodeToString(fingerprint[:])}
		intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": request.ManagerGrant, "title": "Organisation manager", "meta": meta}}
		guard := func(locked context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
			if req.ActorID != request.Owner || len(plan.Expanded) != 1 || plan.Expanded[0].Kind != domain.ChangeCreateNode || plan.Expanded[0].Payload["node_id"] != request.ManagerGrant {
				return fmt.Errorf("onboarding effect denied")
			}
			if e := verify(locked); e != nil {
				return e
			}
			position, e := people.ResolveAsOf(locked, domain.AsOf{})
			if e != nil {
				return e
			}
			actor, _ := auth.FromContext(locked)
			if req.Authorization != nil {
				*req.Authorization = domain.AuthorizationEvidence{Kind: "owner-onboarding", CredentialID: actor.CredentialID, Reference: request.RequestID, PolicyVersion: "garden.organisation-onboarding.v1", AuthorityLedger: "people", AuthorityPosition: position, CheckedAt: clock().UTC()}
			}
			return nil
		}
		var e error
		result, e = appendIntent(call, people, request.Owner, intent, guard)
		return e
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// InspectOrganisationOnboarding is an owner-authenticated historical receipt
// lookup. Absence is reported as unknown, never as a terminal non-effect.
// It remains usable after the signed request expires and does not resubmit it.
func InspectOrganisationOnboarding(ctx context.Context, people *store.PostgresStore, tenant string, public ed25519.PublicKey, request OrganisationOnboarding, signature string, clock func() time.Time) (string, *domain.Operation, error) {
	if people == nil || clock == nil || len(public) != ed25519.PublicKeySize || tenant == "" {
		return "", nil, fmt.Errorf("inspection unavailable")
	}
	p, err := scoped(ctx, tenant, "people.grant", clock().UTC())
	if err != nil || request.Version != "1" || request.Tenant != tenant || request.PeopleLedger != "people" || request.Target != "organisation" || request.Owner != p.Participant || request.ManagerGrant == "" || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(request.RequestID) {
		return "", nil, fmt.Errorf("inspection denied")
	}
	message, err := OrganisationOnboardingMessage(request)
	if err != nil {
		return "", nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != signature || !ed25519.Verify(public, message, sig) {
		return "", nil, fmt.Errorf("invalid owner authorisation")
	}
	if err = recordedOrganisationOwner(ctx, people, tenant, request.Owner); err != nil {
		return "", nil, err
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return "", nil, err
	}
	var count, seq int64
	err = people.DB().QueryRowContext(ctx, `SELECT count(*),COALESCE(max(o.seq),0) FROM operations o, LATERAL jsonb_array_elements(o.changes_json) c(change) WHERE change->>'kind'='CreateNode' AND change->'payload'->>'node_id'=$1 AND change->'payload'->'meta'->>'policy_version'='garden.organisation-onboarding.v1' AND change->'payload'->'meta'->>'owner_signature'=$2 AND change->'payload'->'meta'->'owner_authorisation'=$3::jsonb`, request.ManagerGrant, signature, string(encoded)).Scan(&count, &seq)
	if err == nil && count == 0 {
		return "unknown", nil, nil
	}
	if err != nil || count != 1 {
		return "", nil, fmt.Errorf("authoritative history unavailable")
	}
	tx, err := people.OpenTx(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()
	op, err := tx.GetOperation(ctx, seq)
	if err != nil {
		return "", nil, fmt.Errorf("receipt unavailable")
	}
	return "committed", op, nil
}
