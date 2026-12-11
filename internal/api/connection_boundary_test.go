package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/store"
)

type connectionBoundaryService struct{}

func (connectionBoundaryService) Plan(context.Context, kernel.PlanRequest) (*domain.Plan, error) {
	panic("unexpected plan")
}
func (connectionBoundaryService) Apply(context.Context, kernel.ApplyRequest) (*domain.Operation, error) {
	panic("unexpected apply")
}

func TestConnectionBoundaryDistinguishesDenialAndUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{Subject: "software", Participant: "software:one", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.read:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		failure error
		status  int
	}{{"denied", governance.ErrConnectionDenied, http.StatusForbidden}, {"authority unavailable", errors.New("offline"), http.StatusServiceUnavailable}} {
		t.Run(tc.name, func(t *testing.T) {
			server := Server{Verifier: auth.Verifier{PublicKey: pub, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}, Ledgers: map[string]Ledger{"product": {Service: connectionBoundaryService{}, Store: &store.PostgresStore{}, Tenant: "tenant"}}, CheckConnection: func(context.Context, auth.Principal, string, string, string, string) error { return tc.failure }}
			req := httptest.NewRequest(http.MethodGet, "/v1/ledgers/product/node?id=product%3Aone", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Garden-Connection", "connection:one")
			req.Header.Set("Garden-Connection-Purpose", "development")
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
		})
	}
}

type failingAuth struct{ err error }

func (f failingAuth) AuthenticateRequest(*http.Request, string) (context.Context, error) {
	return nil, f.err
}
func TestAuthenticationOutageIsUnavailableNotForbidden(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{{auth.ErrAuthenticationUnavailable, http.StatusServiceUnavailable}, {auth.ErrIdentityBindingDenied, http.StatusForbidden}} {
		server := Server{Verifier: failingAuth{tc.err}, Ledgers: map[string]Ledger{"product": {Service: connectionBoundaryService{}, Store: &store.PostgresStore{}, Tenant: "tenant"}}}
		req := httptest.NewRequest(http.MethodGet, "/v1/ledgers/product/node?id=p", nil)
		req.Header.Set("Authorization", "Bearer synthetic")
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("status %d, want %d", rec.Code, tc.status)
		}
	}
}
