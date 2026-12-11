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

func TestCredentialAdminRequiresAuthenticatedManagerScope(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	p := auth.Principal{Subject: "owner", Participant: "person:owner", Tenant: "synthetic", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(p, private)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	server := CredentialAdmin{Tenant: "synthetic", Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}, Manage: func(ctx context.Context, grant, target, action string, c governance.Credential) (*domain.Operation, error) {
		actor, ok := auth.FromContext(ctx)
		if !ok || actor.Participant != "person:owner" || grant != "manager" || target != "product" || action != "revoke" || c.ID != "cred:1" {
			t.Fatal("unexpected manager request")
		}
		calls++
		return &domain.Operation{ID: "op:test"}, nil
	}}
	body := `{"manager_grant":"manager","target_ledger":"product","action":"revoke","credential":{"id":"cred:1"}}`
	request := func(bearer, payload string) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/administration/credentials", strings.NewReader(payload))
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		out := httptest.NewRecorder()
		server.ServeHTTP(out, req)
		return out.Code
	}
	if got := request("", body); got != http.StatusUnauthorized {
		t.Fatal(got)
	}
	p.Scopes = []string{"ledger.apply"}
	participant, _ := auth.SignEd25519(p, private)
	if got := request(participant, body); got != http.StatusForbidden {
		t.Fatal(got)
	}
	if got := request(token, strings.Replace(body, `"product"`, `"other"`, 1)); got != http.StatusBadRequest {
		t.Fatal(got)
	}
	if got := request(token, body); got != http.StatusOK || calls != 1 {
		t.Fatalf("status %d calls %d", got, calls)
	}
}
