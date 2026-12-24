package foundation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/store"
)

func TestEstablishDecisionFailsClosedWithoutAvailableDependencies(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	ctx := context.Background()
	empty := &store.PostgresStore{}
	for _, tc := range []struct {
		name                   string
		people, target         *store.PostgresStore
		tenant, owner, manager string
		clock                  func() time.Time
	}{
		{"nil stores", nil, nil, "tenant", "person:owner", "grant:manager", clock},
		{"nil clock", empty, &store.PostgresStore{}, "tenant", "person:owner", "grant:manager", nil},
		{"same store", empty, empty, "tenant", "person:owner", "grant:manager", clock},
		{"stores without connections", &store.PostgresStore{}, empty, "tenant", "person:owner", "grant:manager", clock},
		{"missing tenant", empty, &store.PostgresStore{}, "", "person:owner", "grant:manager", clock},
		{"missing owner", empty, &store.PostgresStore{}, "tenant", "", "grant:manager", clock},
		{"missing manager", empty, &store.PostgresStore{}, "tenant", "person:owner", "", clock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := EstablishDecision(ctx, tc.people, tc.target, tc.tenant, tc.owner, tc.manager, tc.clock); err == nil {
				t.Fatal("unavailable Decision foundation accepted")
			}
		})
	}
}

func TestEstablishDecisionFailsClosedAfterAuthentication(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := (auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}).Authenticate(context.Background(), token, "people.grant")
	if err != nil {
		t.Fatal(err)
	}
	if err = EstablishDecision(ctx, &store.PostgresStore{}, &store.PostgresStore{}, "tenant", "person:owner", "grant:manager", func() time.Time { return now }); err == nil {
		t.Fatal("foundation accepted without genesis scope or available stores")
	}
}

func TestAdoptDecisionFailsClosedWithoutAvailableDependencies(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	zeroClock := func() time.Time { return time.Time{} }
	ctx := context.Background()
	empty := &store.PostgresStore{}
	for _, tc := range []struct {
		name                   string
		people, target         *store.PostgresStore
		tenant, owner, manager string
		clock                  func() time.Time
	}{
		{"nil stores", nil, nil, "tenant", "person:owner", "grant:manager", clock},
		{"nil clock", empty, &store.PostgresStore{}, "tenant", "person:owner", "grant:manager", nil},
		{"zero clock", empty, &store.PostgresStore{}, "tenant", "person:owner", "grant:manager", zeroClock},
		{"same store", empty, empty, "tenant", "person:owner", "grant:manager", clock},
		{"stores without connections", empty, &store.PostgresStore{}, "tenant", "person:owner", "grant:manager", clock},
		{"missing tenant", empty, &store.PostgresStore{}, "", "person:owner", "grant:manager", clock},
		{"missing owner", empty, &store.PostgresStore{}, "tenant", "", "grant:manager", clock},
		{"missing manager", empty, &store.PostgresStore{}, "tenant", "person:owner", "", clock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := AdoptDecision(ctx, tc.people, tc.target, tc.tenant, tc.owner, tc.manager, tc.clock); err == nil {
				t.Fatal("unavailable Decision adoption accepted")
			}
		})
	}
}

func TestAdoptDecisionFailsClosedAfterAuthentication(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := (auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}).Authenticate(context.Background(), token, "people.grant")
	if err != nil {
		t.Fatal(err)
	}
	if err = AdoptDecision(ctx, &store.PostgresStore{}, &store.PostgresStore{}, "tenant", "person:owner", "grant:manager", func() time.Time { return now }); err == nil {
		t.Fatal("adoption accepted without genesis scope or available stores")
	}
}
