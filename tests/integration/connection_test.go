package integration

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

func TestGovernedConnectionLifecycle(t *testing.T) {
	db, dsn := database(t)
	_, targetDSN := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	targetStore, err := store.NewPostgresStore(targetDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer targetStore.Close()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	tenant, target := "tenant.connections", "product"
	owner, verified := seedIdentityOwner(t, people, tenant, target, now)
	seedIdentityParticipant(t, people, verified, owner.Participant, tenant, "software:worker")
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, target, now)
	clock := func() time.Time { return now }
	c := governance.Connection{ID: "connection:worker", Participant: "software:worker", TargetLedger: target, Purpose: "development", Actions: []string{"read", "plan"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour)}
	if _, err = governance.ManageConnection(verified, people, tenant, "missing", "issue", c, clock); err == nil {
		t.Fatal("missing manager issued connection")
	}
	created, err := governance.ManageConnection(verified, people, tenant, manager, "issue", c, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageConnection(verified, people, tenant, manager, "issue", c, clock); err == nil {
		t.Fatal("duplicate connection accepted")
	}
	p := auth.Principal{Participant: c.Participant, Tenant: tenant}
	if pos, err := governance.CheckConnection(context.Background(), people, p, c.ID, target, c.Purpose, "read", now); err != nil || pos < created.Seq {
		t.Fatalf("connection read: %d %v", pos, err)
	}
	// A target Ledger transaction must never be borrowed for People reads or
	// used to imply a cross-Ledger atomic write.
	if err = targetStore.InWriteTransaction(context.Background(), func(targetContext context.Context) error {
		if _, err := governance.CheckConnection(targetContext, people, p, c.ID, target, c.Purpose, "read", now); err != nil {
			return fmt.Errorf("People read escaped its authority: %w", err)
		}
		if err := people.InWriteTransaction(targetContext, func(context.Context) error { return nil }); err == nil {
			return fmt.Errorf("cross-Ledger transaction was accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = people.InWriteTransaction(context.Background(), func(peopleContext context.Context) error {
		if _, err := store.Begin(peopleContext, targetStore.DB()); err == nil {
			return fmt.Errorf("cross-Ledger SQL transaction was accepted")
		}
		tx, err := targetStore.OpenTx(peopleContext)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		locker, ok := tx.(interface{ LockWrites(context.Context) error })
		if !ok {
			return fmt.Errorf("target write guard unavailable")
		}
		if err := locker.LockWrites(peopleContext); err == nil {
			return fmt.Errorf("cross-Ledger write lock was accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		actor                       auth.Principal
		id, target, purpose, action string
		at                          time.Time
	}{
		{p, c.ID, target, c.Purpose, "apply", now},
		{p, c.ID, target, "other", "read", now},
		{p, c.ID, "other", c.Purpose, "read", now},
		{auth.Principal{Participant: "software:other", Tenant: tenant}, c.ID, target, c.Purpose, "read", now},
		{auth.Principal{Participant: c.Participant, Tenant: "other"}, c.ID, target, c.Purpose, "read", now},
		{p, c.ID, target, c.Purpose, "read", c.EffectiveUntil},
		{p, c.ID, target, c.Purpose, "read", c.EffectiveFrom.Add(-time.Nanosecond)},
	} {
		if _, err := governance.CheckConnection(context.Background(), people, test.actor, test.id, test.target, test.purpose, test.action, test.at); !errors.Is(err, governance.ErrConnectionDenied) {
			t.Fatalf("explicit connection denial misclassified: %v", err)
		}
	}
	// Corrupted projections must not grant connection rights: resolution uses
	// authoritative operation and relationship history, not the projection.
	if _, err = db.Exec(`UPDATE nodes SET meta_json=jsonb_set(meta_json,'{actions}','["read","plan","apply"]'::jsonb) WHERE node_id=$1`, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.CheckConnection(context.Background(), people, p, c.ID, target, c.Purpose, "apply", now); !errors.Is(err, governance.ErrConnectionDenied) {
		t.Fatalf("corrupted projection did not produce an explicit denial: %v", err)
	}
	if err = people.RebuildGraphProjections(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Exercise the effect-boundary recheck separately from HTTP admission.
	applyConnection := c
	applyConnection.ID = "connection:apply"
	applyConnection.Actions = []string{"apply"}
	if _, err = governance.ManageConnection(verified, people, tenant, manager, "issue", applyConnection, clock); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	software := auth.Principal{Subject: "software:worker", Participant: c.Participant, Tenant: tenant, Issuer: "connection-test", Audience: "garden", Scopes: []string{"ledger.apply"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	verifier := auth.Verifier{Key: key, Issuer: software.Issuer, Audience: software.Audience, Now: clock}
	softwareContext, err := verifier.Authenticate(context.Background(), fixtureToken(t, software, key), "ledger.apply")
	if err != nil {
		t.Fatal(err)
	}
	softwareContext = gardengate.WithConnection(softwareContext, applyConnection.ID, applyConnection.Purpose)
	gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Now: clock}, Standing: func(context.Context, kernel.ApplyRequest, domain.Plan) error { return nil }, CheckConnection: func(ctx context.Context, p auth.Principal, id, purpose string, at time.Time) (int64, error) {
		return governance.CheckConnection(ctx, people, p, id, target, purpose, "apply", at)
	}}
	evidence := domain.AuthorizationEvidence{}
	request := kernel.ApplyRequest{ActorID: software.Participant, ResolutionID: "standing:test", Authorization: &evidence}
	if err = gate.Authorize(softwareContext, request, domain.Plan{}); err != nil || evidence.ConnectionID != applyConnection.ID || evidence.ConnectionPosition == 0 {
		t.Fatalf("valid connection denied at Gate: %v", err)
	}
	if _, err = governance.ManageConnection(verified, people, tenant, manager, "revoke", applyConnection, clock); err != nil {
		t.Fatal(err)
	}
	if err = gate.Authorize(softwareContext, request, domain.Plan{}); err == nil {
		t.Fatal("previously admitted connection survived revocation at effect boundary")
	}
	before, err := people.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = governance.ManageConnection(verified, people, tenant, manager, "revoke", c, clock); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.CheckConnection(context.Background(), people, p, c.ID, target, c.Purpose, "read", now); !errors.Is(err, governance.ErrConnectionDenied) {
		t.Fatalf("revoked connection did not produce an explicit denial: %v", err)
	}
	tx, err := people.OpenTx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	old, err := tx.GetNode(context.Background(), c.ID, before)
	tx.Rollback()
	if err != nil || old.Meta["status"] != "active" {
		t.Fatalf("connection history lost: %v", err)
	}
	if err = people.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = governance.CheckConnection(context.Background(), people, p, c.ID, target, c.Purpose, "read", now); err == nil || errors.Is(err, governance.ErrConnectionDenied) {
		t.Fatalf("authority outage misclassified as denial: %v", err)
	}
}
