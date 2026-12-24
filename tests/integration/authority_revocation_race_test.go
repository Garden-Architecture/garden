package integration

import (
	"context"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
)

// This characterises the current cross-Ledger gap, not a desired guarantee.
// The barrier is after the real Gate check while the target transaction is open.
func TestCharacterizeCrossLedgerRevocationAfterGate(t *testing.T) {
	_, pd := database(t)
	_, dd := database(t)
	independent := os.Getenv("GARDEN_TEST_RESTORE_DATABASE_URL")
	if independent == "" {
		if os.Getenv("GARDEN_REQUIRE_POSTGRES") == "1" {
			t.Fatal("independent PostgreSQL required")
		}
		t.Skip("independent PostgreSQL not configured")
	}
	t.Setenv("GARDEN_TEST_DATABASE_URL", independent)
	_, td := database(t)
	open := func(dsn string) *store.PostgresStore {
		s, e := store.NewPostgresStore(dsn)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, decisions, target := open(pd), open(dd), open(td)
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tenant, ledger := "tenant.race", "target"
	owner, ownerCtx := seedIdentityOwner(t, people, tenant, ledger, now)
	seedIdentityParticipant(t, people, ownerCtx, owner.Participant, tenant, "person:actor")
	manager := seedManagerGrant(t, people, ownerCtx, owner.Participant, tenant, ledger, now)
	issuer, key := identityOIDCProvider(t)
	binding := governance.IdentityBinding{ID: "binding:race", Issuer: issuer, Subject: "race-subject", Participant: "person:actor", AllowedScopes: []string{"ledger.apply"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e := governance.ManageIdentityBinding(ownerCtx, people, tenant, manager, ledger, "issue", binding, clock); e != nil {
		t.Fatal(e)
	}
	a, e := auth.NewOIDCAccessTokenAuthenticator(context.Background(), issuer, "garden-api", func(ctx context.Context, iss, sub string, at time.Time) (auth.ExternalIdentity, error) {
		return governance.ResolveIdentityBinding(ctx, people, tenant, iss, sub, ledger, at)
	}, clock)
	if e != nil {
		t.Fatal(e)
	}
	token := identityOIDCToken(t, key, issuer, "garden-api", binding.Subject, now, "ledger.apply", "ignored", "ignored")
	req := httptest.NewRequest("POST", "https://garden.example/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	actorCtx, e := a.AuthenticateRequest(req, "ledger.apply")
	if e != nil {
		t.Fatal(e)
	}
	grants := []governance.Grant{{ID: "grant:race-execute", Subject: binding.Participant, Permission: "execute", TargetLedger: ledger, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}, {ID: "grant:race-approve", Subject: owner.Participant, Permission: "approve", TargetLedger: ledger, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}}
	for _, g := range grants {
		if _, e = governance.CreateGrant(ownerCtx, people, tenant, g, clock); e != nil {
			t.Fatal(e)
		}
	}
	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: ledger, Now: clock}
	gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: clock}, CheckCredential: func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, ledger, at)
	}}
	checked := make(chan struct{})
	release := make(chan struct{})
	authorize := func(ctx context.Context, req kernel.ApplyRequest, plan domain.Plan) error {
		if err := gate.Authorize(ctx, req, plan); err != nil {
			return err
		}
		close(checked)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	svc := kernel.NewService(target, planner.NewPlanner(target, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), authorize)
	plan, e := svc.Plan(actorCtx, kernel.PlanRequest{ActorID: binding.Participant, Intents: []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:race", "title": "Synthetic race"}}}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = governance.Approve(ownerCtx, people, decisions, tenant, grants[1].ID, ledger, "approval:race", plan.ID, plan.Hash, binding.Participant, grants[0].ID, now.Add(2*time.Minute), clock); e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() {
		_, err := svc.Apply(actorCtx, kernel.ApplyRequest{ActorID: binding.Participant, PlanID: plan.ID, PlanHash: plan.Hash, ResolutionID: "approval:race"})
		result <- err
	}()
	select {
	case <-checked:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("Gate barrier not reached")
	}
	if _, e = governance.ManageIdentityBinding(ownerCtx, people, tenant, manager, ledger, "revoke", binding, clock); e != nil {
		close(release)
		t.Fatal(e)
	}
	close(release)
	select {
	case e = <-result:
		if e != nil {
			t.Fatalf("expected existing race to permit the already authorised effect: %v", e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("target Apply did not finish")
	}
	position, e := target.ResolveAsOf(context.Background(), domain.AsOf{})
	if e != nil || position != 1 {
		t.Fatalf("target effect not recorded: position=%d error=%v", position, e)
	}
}
