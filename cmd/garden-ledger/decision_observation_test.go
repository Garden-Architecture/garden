package main

import (
	"context"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/store"
)

func TestDecisionObservationRequiresDecisionLedgerAuthenticationAndConnection(t *testing.T) {
	for _, tc := range []struct {
		enabled    bool
		ledger     string
		connection bool
		mode       string
		public     bool
		allowed    bool
	}{
		{false, "product", false, "legacy", false, true},
		{true, "decision", true, "oidc", false, true},
		{true, "decision", true, "legacy", true, true},
		{true, "decision", false, "oidc", false, false},
		{true, "decision", true, "legacy", false, false},
		{true, "product", true, "oidc", false, false},
		{true, "organisation", true, "oidc", false, false},
	} {
		if got := validateDecisionObservation(tc.enabled, tc.ledger, tc.connection, tc.mode, tc.public) == nil; got != tc.allowed {
			t.Errorf("observation configuration %+v: allowed %v", tc, got)
		}
	}
}

func TestDecisionObservationCompositionFailsClosedWithoutAuthority(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	decision := &store.PostgresStore{}
	credentialCheck := func(context.Context, auth.Principal, time.Time) error { return nil }
	observation := newDecisionObservation(nil, nil, decision, "tenant", func() time.Time { return now }, credentialCheck)
	if observation.People != nil || observation.Decision != decision || observation.Tenant != "tenant" || observation.Now == nil || observation.CheckCredential == nil || observation.CheckConnection == nil || observation.CheckDecisionAuthority == nil {
		t.Fatalf("Decision observation composition incomplete: %+v", observation)
	}
	if observation.Now() != now {
		t.Fatal("Decision observation clock not wired")
	}
	if err := observation.CheckDecisionAuthority(context.Background(), nil, "tenant"); err == nil {
		t.Fatal("Decision authority accepted without a Ledger store")
	}
	if err := observation.CheckDecisionAuthority(context.Background(), &store.PostgresStore{}, "tenant"); err == nil {
		t.Fatal("Decision authority accepted without established identity")
	}
	principal := auth.Principal{Tenant: "tenant", Participant: "participant:reader"}
	if err := observation.CheckConnection(context.Background(), principal, "connection:reader", "review", now); err == nil {
		t.Fatal("Decision observation accepted without People authority")
	}
	emptyPeople := newDecisionObservation(nil, &store.PostgresStore{}, decision, "tenant", func() time.Time { return now }, credentialCheck)
	if err := emptyPeople.CheckConnection(context.Background(), principal, "connection:reader", "review", now); err == nil {
		t.Fatal("Decision observation accepted without People connection state")
	}
}
