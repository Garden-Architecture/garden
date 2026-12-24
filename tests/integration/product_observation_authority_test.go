package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

// This exercises the actual People Ledger grant lifecycle. It does not expose a
// Product read API or prove a cross-Ledger disclosure guarantee.
func TestProductObservationAuthorityIsPurposeAndProductScoped(t *testing.T) {
	_, dsn := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	owner := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "fixture", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	token, err := auth.SignEd25519(owner, priv)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := (auth.Verifier{PublicKey: pub, Issuer: "issuer", Audience: "garden", Now: clock}).Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = genesis.Establish(ctx, people, genesis.Spec{TenantID: "fixture", LedgerID: "people", OwnerID: owner.Participant, AuthorityUntil: now.Add(time.Hour)}, clock); err != nil {
		t.Fatal(err)
	}
	manager := governance.Grant{ID: "grant:manager", Subject: owner.Participant, Permission: "manage", TargetLedger: "product", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(20 * time.Minute)}
	if _, err = governance.CreateGrant(ctx, people, "fixture", manager, clock); err != nil {
		t.Fatal(err)
	}
	grant := governance.Grant{ID: "grant:gate-view", Subject: "software:chatgpt", Permission: "observe-product", TargetLedger: "product", TargetResource: "product:gate", Purpose: "review-gate", PolicyVersion: governance.ProductObservationPolicyVersion, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	bad := grant
	bad.ID = "grant:unbounded"
	bad.TargetResource = "*"
	if _, err = governance.ManageGrant(ctx, people, "fixture", manager.ID, "create", bad, clock); err == nil {
		t.Fatal("unbounded Product scope accepted")
	}
	bad = grant
	bad.ID = "grant:ignored-restriction"
	bad.AllowedResources = []string{"job:only"}
	if _, err = governance.ManageGrant(ctx, people, "fixture", manager.ID, "create", bad, clock); err == nil {
		t.Fatal("unsupported narrowing constraint silently ignored")
	}
	for _, tc := range []struct {
		root       string
		increments []string
	}{
		{"*", nil}, {"goal:only", []string{"depends-on"}}, {"goal:only", []string{"contains", "contains"}},
	} {
		bad = grant
		bad.ID = "grant:invalid-subtree"
		bad.PolicyVersion = governance.ProductSubtreeObservationPolicyVersion
		bad.AllowedResources = []string{tc.root}
		bad.AllowedIncrements = tc.increments
		if _, err = governance.ManageGrant(ctx, people, "fixture", manager.ID, "create", bad, clock); err == nil {
			t.Fatal("invalid subtree or traversal constraint accepted")
		}
	}
	if _, err = governance.ManageGrant(ctx, people, "fixture", manager.ID, "create", grant, clock); err != nil {
		t.Fatal(err)
	}
	resolve := func(actor, product, purpose string, at time.Time) error {
		_, e := governance.ResolveProductObservationGrant(ctx, people, grant.ID, actor, product, purpose, at)
		return e
	}
	if err = resolve(grant.Subject, grant.TargetResource, grant.Purpose, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		actor, product, purpose string
		at                      time.Time
	}{{"other", grant.TargetResource, grant.Purpose, now}, {grant.Subject, "product:other", grant.Purpose, now}, {grant.Subject, grant.TargetResource, "other-purpose", now}, {grant.Subject, grant.TargetResource, grant.Purpose, grant.EffectiveUntil}} {
		if !errors.Is(resolve(tc.actor, tc.product, tc.purpose, tc.at), governance.ErrProductObservationDenied) {
			t.Fatal("out-of-scope observation accepted")
		}
	}
	if ok, err := governance.CheckGrant(ctx, people, grant.ID, grant.Subject, "observe", "product", now); err != nil || ok {
		t.Fatalf("scoped grant conferred Ledger-wide observation: %v %v", ok, err)
	}
	if ok, err := governance.CheckGrant(ctx, people, grant.ID, grant.Subject, "observe-product", "product", now); err == nil || ok {
		t.Fatal("generic Ledger checker accepted scoped Product observation")
	}
	if _, err = governance.ManageGrant(ctx, people, "fixture", manager.ID, "revoke", governance.Grant{ID: grant.ID, TargetLedger: "product"}, clock); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(resolve(grant.Subject, grant.TargetResource, grant.Purpose, now), governance.ErrProductObservationDenied) {
		t.Fatal("revoked observation accepted")
	}
	if _, err = governance.ResolveProductObservationGrant(ctx, nil, grant.ID, grant.Subject, grant.TargetResource, grant.Purpose, now); !errors.Is(err, governance.ErrProductObservationUnavailable) {
		t.Fatal("unavailable authority misclassified")
	}
}
