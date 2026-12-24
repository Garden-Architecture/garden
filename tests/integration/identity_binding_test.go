package integration

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

func TestGovernedExternalIdentityBindingsFailClosed(t *testing.T) {
	_, peopleDSN := database(t)
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()

	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tenant, target := "tenant.identity", "product"
	owner, verified := seedIdentityOwner(t, people, tenant, target, now)
	seedIdentityParticipant(t, people, verified, owner.Participant, tenant, "person:garden")
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, target, now)
	clock := func() time.Time { return now }

	first := governance.IdentityBinding{
		ID:             "binding:identity-one",
		Issuer:         "https://idp.one.example",
		Subject:        "subject-one",
		Participant:    "person:garden",
		AllowedScopes:  []string{"ledger.read:product", "ledger.plan", "ledger.apply"},
		EffectiveFrom:  now.Add(-time.Minute),
		EffectiveUntil: now.Add(10 * time.Minute),
	}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", first, clock); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", first, clock); err == nil {
		t.Fatal("duplicate active identity binding accepted")
	}

	resolved, err := governance.ResolveIdentityBinding(ctx, people, tenant, first.Issuer, first.Subject, target, now)
	if err != nil || resolved.BindingID != first.ID || resolved.Participant != first.Participant || resolved.Tenant != tenant {
		t.Fatalf("resolved binding: %+v %v", resolved, err)
	}
	principal := auth.Principal{CredentialID: first.ID, Subject: first.Subject, Participant: first.Participant, Tenant: tenant, Issuer: first.Issuer, Audience: "garden-api", Scopes: []string{"ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	if err = governance.CheckCredential(ctx, people, principal, target, now); err != nil {
		t.Fatalf("valid external identity denied: %v", err)
	}
	// A forged participant in a mutable projection cannot change the Garden
	// identity derived from immutable binding history, including at the Gate.
	if _, err = people.DB().ExecContext(ctx, `UPDATE nodes SET meta_json=jsonb_set(meta_json,'{participant}',to_jsonb('person:attacker'::text)) WHERE node_id=$1`, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, tenant, first.Issuer, first.Subject, target, now); !errors.Is(err, auth.ErrAuthenticationUnavailable) {
		t.Fatalf("corrupted identity projection accepted: %v", err)
	}
	if err = governance.CheckCredential(ctx, people, principal, target, now); err == nil {
		t.Fatal("corrupted identity projection passed effect-boundary recheck")
	}
	if err = people.RebuildGraphProjections(ctx); err != nil {
		t.Fatal(err)
	}
	overScoped := principal
	overScoped.Scopes = append(append([]string{}, principal.Scopes...), "people.grant")
	if err = governance.CheckCredential(ctx, people, overScoped, target, now); err == nil {
		t.Fatal("binding granted a scope not present in its People Ledger record")
	}
	impersonated := principal
	impersonated.Participant = "person:other"
	if err = governance.CheckCredential(ctx, people, impersonated, target, now); err == nil {
		t.Fatal("identity binding impersonated another participant")
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, "other-tenant", first.Issuer, first.Subject, target, now); err == nil {
		t.Fatal("identity binding crossed tenant")
	}

	beforeMigration, err := people.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	migrated := first
	migrated.ID = "binding:identity-two"
	migrated.Issuer = "https://idp.two.example"
	migrated.Subject = "subject-two"
	migrated.Supersedes = first.ID
	migrationOperation, err := governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", migrated, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, tenant, first.Issuer, first.Subject, target, now); err == nil {
		t.Fatal("superseded binding remained current")
	}
	resolved, err = governance.ResolveIdentityBinding(ctx, people, tenant, migrated.Issuer, migrated.Subject, target, now)
	if err != nil || resolved.BindingID != migrated.ID {
		t.Fatalf("migrated binding unavailable: %+v %v", resolved, err)
	}
	tx, err := people.OpenTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	historical, err := tx.GetNode(ctx, first.ID, beforeMigration)
	tx.Rollback()
	if err != nil || historical.Meta["status"] != "active" {
		t.Fatalf("pre-migration binding history lost: %#v %v", historical, err)
	}
	var oldLinkRetired bool
	if err = people.DB().QueryRowContext(ctx, `SELECT retired_seq IS NOT NULL FROM links WHERE from_node_id=$1 AND to_node_id=$2 AND type='identifies'`, first.ID, first.Participant).Scan(&oldLinkRetired); err != nil || !oldLinkRetired {
		t.Fatalf("superseded identity relationship was not retired: %v %v", oldLinkRetired, err)
	}

	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, target, "revoke", migrated, clock); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, tenant, migrated.Issuer, migrated.Subject, target, now); err == nil {
		t.Fatal("revoked identity binding remained current")
	}
	migratedPrincipal := principal
	migratedPrincipal.CredentialID = migrated.ID
	migratedPrincipal.Issuer = migrated.Issuer
	migratedPrincipal.Subject = migrated.Subject
	if err = governance.CheckCredential(ctx, people, migratedPrincipal, target, now); err == nil {
		t.Fatal("revoked binding remained usable at the effect boundary")
	}
	if migrationOperation == nil || migrationOperation.Seq == 0 {
		t.Fatal("migration operation was not recorded")
	}

	relationship := governance.IdentityBinding{ID: "binding:relationship-one", Issuer: "https://idp.relationship.example", Subject: "relationship-subject", Participant: "person:garden", AllowedScopes: []string{"ledger.apply"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	relationshipOperation, err := governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", relationship, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = people.DB().ExecContext(ctx, `UPDATE links SET retired_seq=$1 WHERE from_node_id=$2 AND to_node_id=$3 AND type='identifies'`, relationshipOperation.Seq, relationship.ID, relationship.Participant); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, tenant, relationship.Issuer, relationship.Subject, target, now); err == nil {
		t.Fatal("binding without a current participant relationship resolved")
	}
	if err = people.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, tenant, relationship.Issuer, relationship.Subject, target, now); !errors.Is(err, auth.ErrAuthenticationUnavailable) {
		t.Fatalf("identity authority outage misclassified: %v", err)
	}
}

func TestExternalIdentityBindingAmbiguityFailsClosed(t *testing.T) {
	_, peopleDSN := database(t)
	people, err := store.NewPostgresStore(peopleDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tenant, target := "tenant.ambiguous", "product"
	owner, verified := seedIdentityOwner(t, people, tenant, target, now)
	seedIdentityParticipant(t, people, verified, owner.Participant, tenant, "person:garden")
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, target, now)
	binding := governance.IdentityBinding{ID: "binding:ambiguous-one", Issuer: "https://idp.ambiguous.example", Subject: "ambiguous-subject", Participant: "person:garden", AllowedScopes: []string{"ledger.apply"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", binding, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{CredentialID: binding.ID, Subject: binding.Subject, Participant: binding.Participant, Tenant: tenant, Issuer: binding.Issuer, Audience: "garden-api", Scopes: []string{"ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	if err = governance.CheckCredential(ctx, people, principal, target, now); err != nil {
		t.Fatal(err)
	}
	// This deliberate projection corruption stands in for a concurrent or
	// privileged duplicate. Authentication and the effect boundary must fail
	// closed rather than selecting one active binding.
	if _, err = people.DB().ExecContext(ctx, `INSERT INTO nodes(node_id,title,meta_json,created_seq) SELECT 'binding:ambiguous-two',title,meta_json,created_seq FROM nodes WHERE node_id=$1`, binding.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ResolveIdentityBinding(ctx, people, tenant, binding.Issuer, binding.Subject, target, now); err == nil {
		t.Fatal("ambiguous active identity bindings resolved")
	}
	if err = governance.CheckCredential(ctx, people, principal, target, now); err == nil {
		t.Fatal("ambiguous identity binding passed the effect-boundary check")
	}
	replacement := binding
	replacement.ID = "binding:ambiguous-three"
	replacement.Issuer = "https://idp.replacement.example"
	replacement.Subject = "replacement-subject"
	replacement.Supersedes = binding.ID
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, target, "issue", replacement, func() time.Time { return now }); err == nil {
		t.Fatal("ambiguous identity relationship was superseded")
	}
}

func TestOIDCIdentityReachesGateWithoutTokenAuthority(t *testing.T) {
	testOIDCIdentityReachesGateWithoutTokenAuthority(t, false)
}

func TestMLDSAIdentityReachesGateWithoutTokenAuthority(t *testing.T) {
	testOIDCIdentityReachesGateWithoutTokenAuthority(t, true)
}

func testOIDCIdentityReachesGateWithoutTokenAuthority(t *testing.T, postQuantum bool) {
	_, peopleDSN := database(t)
	_, decisionsDSN := database(t)
	_, targetDSN := database(t)
	open := func(dsn string) *store.PostgresStore {
		t.Helper()
		result, err := store.NewPostgresStore(dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { result.Close() })
		return result
	}
	people, decisions, targetLedger := open(peopleDSN), open(decisionsDSN), open(targetDSN)
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tenant, ledgerID := "tenant.oidc", "target"
	owner, verified := seedIdentityOwner(t, people, tenant, ledgerID, now)
	seedIdentityParticipant(t, people, verified, owner.Participant, tenant, "person:garden")
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, ledgerID, now)

	var issuer string
	var token string
	if postQuantum {
		issuer, token = identityMLDSAProviderAndToken(t, now)
	} else {
		var signingKey *rsa.PrivateKey
		issuer, signingKey = identityOIDCProvider(t)
		token = identityOIDCToken(t, signingKey, issuer, "garden-api", "external-subject", now, "ledger.plan ledger.apply people.grant", "person:attacker", "attacker")
	}
	binding := governance.IdentityBinding{ID: "binding:oidc-live", Issuer: issuer, Subject: "external-subject", Participant: "person:garden", AllowedScopes: []string{"ledger.plan", "ledger.apply", "ledger.read:target"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err := governance.ManageIdentityBinding(verified, people, tenant, manager, ledgerID, "issue", binding, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	resolve := func(ctx context.Context, tokenIssuer, subject string, at time.Time) (auth.ExternalIdentity, error) {
		return governance.ResolveIdentityBinding(ctx, people, tenant, tokenIssuer, subject, ledgerID, at)
	}
	var authenticator *auth.OIDCAccessTokenAuthenticator
	var err error
	policyID := "policy:synthetic-v1"
	if postQuantum {
		policy := auth.AlgorithmPolicy{Version: policyID, EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"ML-DSA-65"}}
		if _, err := governance.ManageAuthenticationPolicy(verified, people, tenant, manager, ledgerID, "issue", policy.Version, issuer, policy, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
		authenticator, err = auth.NewPolicyOIDCAccessTokenAuthenticator(ctx, issuer, "garden-api", resolve, func(c context.Context, iss string, at time.Time) (auth.AlgorithmPolicy, error) {
			return governance.ResolveAuthenticationPolicy(c, people, tenant, ledgerID, iss, policyID, at)
		}, func() time.Time { return now })
	} else {
		authenticator, err = auth.NewOIDCAccessTokenAuthenticator(ctx, issuer, "garden-api", resolve, func() time.Time { return now })
	}
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://garden.example/v1/ledgers/target/plan", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	authenticated, err := authenticator.AuthenticateRequest(request, "ledger.apply")
	if err != nil {
		t.Fatal(err)
	}
	principal, _ := auth.FromContext(authenticated)
	if principal.Participant != "person:garden" || principal.Tenant != tenant || principal.CredentialID != binding.ID {
		t.Fatalf("token claims displaced durable identity: %+v", principal)
	}
	for _, scope := range principal.Scopes {
		if scope == "people.grant" {
			t.Fatal("token-only scope survived binding intersection")
		}
	}

	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: ledgerID, Now: func() time.Time { return now }}
	gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: func() time.Time { return now }}, CheckCredential: func(ctx context.Context, p auth.Principal, at time.Time) error {
		if err := governance.CheckCredential(ctx, people, p, ledgerID, at); err != nil {
			return err
		}
		if postQuantum {
			if p.AuthPolicy != policyID {
				return fmt.Errorf("policy missing")
			}
			policy, err := governance.ResolveAuthenticationPolicy(ctx, people, tenant, ledgerID, issuer, p.AuthPolicy, at)
			if err != nil {
				return err
			}
			return policy.CheckTokenAlgorithm(p.AuthAlgorithm, at)
		}
		return nil
	}}
	svc := kernel.NewService(targetLedger, planner.NewPlanner(targetLedger, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	server := httptest.NewServer(api.Server{Verifier: authenticator, Ledgers: map[string]api.Ledger{ledgerID: {Service: svc, Store: targetLedger, Tenant: tenant}}})
	defer server.Close()
	post := func(path string, body interface{}) *http.Response {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	planResponse := post("/v1/ledgers/target/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:oidc", "title": "OIDC change"}}}})
	var plan domain.Plan
	if planResponse.StatusCode != http.StatusOK || json.NewDecoder(planResponse.Body).Decode(&plan) != nil || plan.ID == "" {
		planResponse.Body.Close()
		t.Fatalf("OIDC plan failed: %d", planResponse.StatusCode)
	}
	planResponse.Body.Close()
	before, err := targetLedger.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	denied := post("/v1/ledgers/target/apply", map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "missing"})
	denied.Body.Close()
	if denied.StatusCode == http.StatusOK {
		t.Fatal("token or binding scope manufactured Garden authority")
	}
	after, err := targetLedger.ResolveAsOf(ctx, domain.AsOf{})
	if err != nil || after != before {
		t.Fatalf("denied OIDC effect changed history: %d %v", after, err)
	}

	execute := governance.Grant{ID: "grant:oidc-execute", Subject: binding.Participant, Permission: "execute", TargetLedger: ledgerID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	approve := governance.Grant{ID: "grant:oidc-approve", Subject: owner.Participant, Permission: "approve", TargetLedger: ledgerID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	for _, grant := range []governance.Grant{execute, approve} {
		if _, err = governance.CreateGrant(verified, people, tenant, grant, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:oidc", plan.ID, plan.Hash, binding.Participant, execute.ID, now.Add(2*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	applied := post("/v1/ledgers/target/apply", map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "approval:oidc"})
	var operation domain.Operation
	if applied.StatusCode != http.StatusOK || json.NewDecoder(applied.Body).Decode(&operation) != nil {
		applied.Body.Close()
		t.Fatalf("approved OIDC effect failed: %d", applied.StatusCode)
	}
	applied.Body.Close()
	if operation.ActorID != binding.Participant || operation.Authorization == nil || operation.Authorization.CredentialID != binding.ID {
		t.Fatalf("OIDC provenance missing: %+v", operation)
	}

	staleContext, err := authenticator.AuthenticateRequest(request, "ledger.apply")
	if err != nil {
		t.Fatal(err)
	}
	stalePlan, err := svc.Plan(staleContext, kernel.PlanRequest{ActorID: binding.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:stale-oidc", "title": "Stale OIDC change"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:stale-oidc", stalePlan.ID, stalePlan.Hash, binding.Participant, execute.ID, now.Add(2*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if postQuantum {
		before, err := targetLedger.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = governance.ManageAuthenticationPolicy(verified, people, tenant, manager, ledgerID, "revoke", policyID, issuer, auth.AlgorithmPolicy{}, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
		if _, err = svc.Apply(staleContext, kernel.ApplyRequest{ActorID: binding.Participant, PlanID: stalePlan.ID, PlanHash: stalePlan.Hash, ResolutionID: "approval:stale-oidc"}); err == nil {
			t.Fatal("revoked policy permitted a previously authenticated effect")
		}
		after, err := targetLedger.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil || before != after {
			t.Fatalf("revoked policy changed target history: %d -> %d (%v)", before, after, err)
		}
		policyID = "policy:synthetic-v2"
		replacement := auth.AlgorithmPolicy{Version: policyID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"ML-DSA-65"}}
		if _, err = governance.ManageAuthenticationPolicy(verified, people, tenant, manager, ledgerID, "issue", policyID, issuer, replacement, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
		staleContext, err = authenticator.AuthenticateRequest(request, "ledger.apply")
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, ledgerID, "revoke", binding, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Apply(staleContext, kernel.ApplyRequest{ActorID: binding.Participant, PlanID: stalePlan.ID, PlanHash: stalePlan.Hash, ResolutionID: "approval:stale-oidc"}); err == nil {
		t.Fatal("previously authenticated revoked OIDC binding applied")
	}
	refused := post("/v1/ledgers/target/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:denied", "title": "Denied"}}}})
	refused.Body.Close()
	if refused.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked binding status: %d", refused.StatusCode)
	}
	if err = people.Close(); err != nil {
		t.Fatal(err)
	}
	outage := post("/v1/ledgers/target/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:unavailable", "title": "Unavailable"}}}})
	outage.Body.Close()
	if outage.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unavailable People authority status: %d", outage.StatusCode)
	}
}

func seedIdentityOwner(t *testing.T, people *store.PostgresStore, tenant, target string, now time.Time) (auth.Principal, context.Context) {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	owner := auth.Principal{Subject: "owner-service", Participant: "person:owner", Tenant: tenant, Issuer: "identity-test-issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant", "decision.approve"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	verifier := auth.Verifier{Key: key, Issuer: owner.Issuer, Audience: owner.Audience, Now: func() time.Time { return now }}
	verified, err := verifier.Authenticate(context.Background(), fixtureToken(t, owner, key), "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = genesis.Establish(verified, people, genesis.Spec{TenantID: tenant, LedgerID: "people", OwnerID: owner.Participant, AuthorityUntil: now.Add(2 * time.Hour)}, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	return owner, verified
}

func seedIdentityParticipant(t *testing.T, people *store.PostgresStore, verified context.Context, owner, tenant, participant string) {
	t.Helper()
	meta := map[string]interface{}{"kind": "participant", "tenant": tenant, "status": "active"}
	intent := domain.Intent{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": participant, "title": "OIDC participant", "meta": meta}}
	authorize := func(call context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
		actor, ok := auth.FromContext(call)
		if !ok || actor.Tenant != tenant || actor.Participant != owner || req.ActorID != owner || len(plan.Expanded) != 1 {
			return fmt.Errorf("participant fixture denied")
		}
		change := plan.Expanded[0]
		plannedMeta, _ := change.Payload["meta"].(map[string]interface{})
		if change.Kind != domain.ChangeCreateNode || change.Payload["node_id"] != participant || change.Payload["title"] != "OIDC participant" || plannedMeta["kind"] != "participant" || plannedMeta["tenant"] != tenant || plannedMeta["status"] != "active" {
			return fmt.Errorf("participant fixture scope denied")
		}
		return nil
	}
	svc := kernel.NewService(people, planner.NewPlanner(people, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), authorize)
	plan, err := svc.Plan(verified, kernel.PlanRequest{ActorID: owner, Intents: []domain.Intent{intent}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Apply(verified, kernel.ApplyRequest{ActorID: owner, PlanID: plan.ID, PlanHash: plan.Hash}); err != nil {
		t.Fatal(err)
	}
}

func seedManagerGrant(t *testing.T, people *store.PostgresStore, verified context.Context, owner, tenant, target string, now time.Time) string {
	t.Helper()
	grant := governance.Grant{ID: "grant:identity-manager", Subject: owner, Permission: "manage", TargetLedger: target, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(30 * time.Minute)}
	if _, err := governance.CreateGrant(verified, people, tenant, grant, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	return grant.ID
}

func identityOIDCProvider(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": []map[string]string{{"kty": "RSA", "kid": "identity-test-key", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes())}}})
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(mux)
	server.Listener = listener
	server.Start()
	issuer = "http://" + listener.Addr().String()
	t.Cleanup(server.Close)
	return issuer, key
}

func identityOIDCToken(t *testing.T, key *rsa.PrivateKey, issuer, audience, subject string, now time.Time, scopes, participant, tenant string) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "at+jwt", "kid": "identity-test-key"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]interface{}{"iss": issuer, "aud": audience, "sub": subject, "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(), "scope": scopes, "participant": participant, "tenant": tenant})
	if err != nil {
		t.Fatal(err)
	}
	body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(body))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(signature)
}
