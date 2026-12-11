package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

func TestIdentityBindingAdminRequiresManagerScopeAndTenant(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := auth.Principal{CredentialID: "credential:manager", Subject: "owner", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden-api", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	validToken, err := auth.SignEd25519(valid, private)
	if err != nil {
		t.Fatal(err)
	}
	otherScope := valid
	otherScope.Scopes = []string{"ledger.read:product"}
	otherToken, _ := auth.SignEd25519(otherScope, private)
	otherTenant := valid
	otherTenant.Tenant = "other"
	tenantToken, _ := auth.SignEd25519(otherTenant, private)
	jwtToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"at+jwt"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"subject"}`)) + ".signature"
	handle := IdentityBindingAdmin{
		Tenant:   "garden",
		Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden-api", Now: func() time.Time { return now }},
		Manage: func(_ context.Context, manager, target, action string, binding governance.IdentityBinding) (*domain.Operation, error) {
			if manager != "grant:manager" || target != "product" || action != "issue" || binding.ID != "binding:external" || binding.Issuer != "https://idp.example" || binding.Subject != "subject-1" || binding.Participant != "person:garden" {
				t.Fatalf("unexpected management request: %+v", binding)
			}
			return &domain.Operation{ID: "op:accepted"}, nil
		},
	}
	body := `{"manager_grant":"grant:manager","target_ledger":"product","action":"issue","binding":{"id":"binding:external","issuer":"https://idp.example","subject":"subject-1","participant":"person:garden","scopes":["ledger.read:product"],"effective_from":"2026-11-30T11:00:00Z","effective_until":"2026-12-01T12:00:00Z"}}`
	for _, tc := range []struct {
		name, token string
		status      int
	}{
		{"valid", validToken, http.StatusOK},
		{"missing scope", otherToken, http.StatusForbidden},
		{"wrong tenant", tenantToken, http.StatusForbidden},
		{"JWT is not owner administration", jwtToken, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/administration/identity-bindings", strings.NewReader(body))
			request.Header.Set("Authorization", "Bearer "+tc.token)
			response := httptest.NewRecorder()
			handle.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("status=%d, body=%s", response.Code, response.Body.String())
			}
			if tc.status == http.StatusOK {
				var op domain.Operation
				if json.Unmarshal(response.Body.Bytes(), &op) != nil || op.ID != "op:accepted" {
					t.Fatalf("unexpected response: %s", response.Body.String())
				}
			}
		})
	}
}
