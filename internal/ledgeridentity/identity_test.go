package ledgeridentity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/store"
)

func TestValidateActiveBindingRequiresExactDurableIdentityAndActiveValidator(t *testing.T) {
	valid := Identity{Tenant: "tenant", Ledger: "decision", Validator: "decision.v1"}
	if err := validateActiveBinding(valid, "tenant", "decision", "decision.v1"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		actual         Identity
		tenant, ledger string
		active         string
	}{
		{"empty tenant", valid, "", "decision", "decision.v1"},
		{"other tenant", valid, "other", "decision", "decision.v1"},
		{"other ledger", valid, "tenant", "product", "decision.v1"},
		{"empty registered validator", Identity{Tenant: "tenant", Ledger: "decision"}, "tenant", "decision", ""},
		{"empty active validator", valid, "tenant", "decision", ""},
		{"other active validator", valid, "tenant", "decision", "decision.v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateActiveBinding(tc.actual, tc.tenant, tc.ledger, tc.active); err == nil {
				t.Fatal("invalid active binding accepted")
			}
		})
	}
}

func TestRequireActiveBindingFailsClosedWithoutStoreOrIdentityInputs(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		store  *store.PostgresStore
		tenant string
		ledger string
	}{
		{"missing store", nil, "tenant", "decision"},
		{"store without connection", &store.PostgresStore{}, "tenant", "decision"},
		{"missing tenant", &store.PostgresStore{}, "", "decision"},
		{"missing ledger", &store.PostgresStore{}, "tenant", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := RequireActiveBinding(ctx, tc.store, tc.tenant, tc.ledger); err == nil {
				t.Fatal("unavailable binding accepted")
			}
		})
	}
}

func TestAdoptFailsClosedWithoutAuthorityOrInputs(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := Identity{Tenant: "tenant", Ledger: "decision", Validator: "decision.v1"}
	verify := func(context.Context, store.Tx) error { return nil }
	authenticate := func(scopes []string, expires time.Time) context.Context {
		t.Helper()
		principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: scopes, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: expires.Unix()}
		token, err := auth.SignEd25519(principal, private)
		if err != nil {
			t.Fatal(err)
		}
		ctx, err := (auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}).Authenticate(context.Background(), token, scopes[0])
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	verified := authenticate([]string{"garden.genesis"}, now.Add(time.Hour))
	withoutGenesis := authenticate([]string{"people.grant"}, now.Add(time.Hour))
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		st     *store.PostgresStore
		id     Identity
		now    time.Time
		verify VerifyAdoption
	}{
		{"unauthenticated", context.Background(), &store.PostgresStore{}, valid, now, verify},
		{"missing genesis scope", withoutGenesis, &store.PostgresStore{}, valid, now, verify},
		{"expired principal", verified, &store.PostgresStore{}, valid, now.Add(2 * time.Hour), verify},
		{"missing store", verified, nil, valid, now, verify},
		{"store without connection", verified, &store.PostgresStore{}, valid, now, verify},
		{"missing tenant", verified, &store.PostgresStore{}, Identity{Ledger: "decision", Validator: "decision.v1"}, now, verify},
		{"missing ledger", verified, &store.PostgresStore{}, Identity{Tenant: "tenant", Validator: "decision.v1"}, now, verify},
		{"missing validator", verified, &store.PostgresStore{}, Identity{Tenant: "tenant", Ledger: "decision"}, now, verify},
		{"other tenant", verified, &store.PostgresStore{}, Identity{Tenant: "tenant.other", Ledger: "decision", Validator: "decision.v1"}, now, verify},
		{"missing clock", verified, &store.PostgresStore{}, valid, time.Time{}, verify},
		{"missing verification", verified, &store.PostgresStore{}, valid, now, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Adopt(tc.ctx, tc.st, tc.id, tc.now, tc.verify); err == nil {
				t.Fatal("unavailable or unauthenticated adoption accepted")
			}
		})
	}
}
