package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

func TestConnectionAdminRequiresManagerCredential(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	other := principal
	other.Scopes = []string{"ledger.apply"}
	otherToken, err := auth.SignEd25519(other, private)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	handler := ConnectionAdmin{Tenant: "garden", Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}, Manage: func(_ context.Context, manager, action string, c governance.Connection) (*domain.Operation, error) {
		calls++
		if manager != "grant:manager" || action != "issue" || c.ID != "connection:one" || c.TargetLedger != "product" || c.Participant != "software:one" {
			t.Fatal("incorrect connection input")
		}
		return &domain.Operation{ID: "op:test"}, nil
	}}
	body := `{"manager_grant":"grant:manager","action":"issue","connection":{"id":"connection:one","participant":"software:one","target_ledger":"product","purpose":"development","actions":["read"],"effective_from":"2026-12-02T11:00:00Z","effective_until":"2026-12-02T13:00:00Z"}}`
	for _, tc := range []struct {
		token, body string
		status      int
	}{{token, body, http.StatusOK}, {otherToken, body, http.StatusForbidden}, {token, strings.Replace(body, `"purpose":"development"`, `"unknown":"x"`, 1), http.StatusBadRequest}, {"", body, http.StatusUnauthorized}} {
		req := httptest.NewRequest(http.MethodPost, "/v1/administration/connections", strings.NewReader(tc.body))
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("status %d, want %d", rec.Code, tc.status)
		}
	}
	if calls != 1 {
		t.Fatalf("management called %d times", calls)
	}
}
