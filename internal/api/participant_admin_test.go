package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/governance"
)

func TestParticipantAdminRequiresManagerScopeAndStrictInput(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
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

	type managedCall struct {
		manager, target, action string
		participant             governance.Participant
	}
	var calls []managedCall
	handle := ParticipantAdmin{
		Tenant:            "garden",
		AllowOrganisation: true,
		Verifier:          auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden-api", Now: func() time.Time { return now }},
		Manage: func(_ context.Context, manager, target, action string, participant governance.Participant) (*domain.Operation, error) {
			calls = append(calls, managedCall{manager: manager, target: target, action: action, participant: participant})
			return &domain.Operation{ID: "op:accepted"}, nil
		},
	}
	createBody := `{"manager_grant":"grant:manager","target_ledger":"product","action":"create","participant":{"id":"person:alice","title":"Alice"}}`
	revokeBody := `{"manager_grant":"grant:manager","target_ledger":"organisation","action":"revoke","participant":{"id":"person:alice"}}`
	for _, tc := range []struct {
		name, token, method, path, body string
		status                          int
	}{
		{"valid create", validToken, http.MethodPost, "/v1/administration/participants", createBody, http.StatusOK},
		{"valid revoke with opt-in target", validToken, http.MethodPost, "/v1/administration/participants", revokeBody, http.StatusOK},
		{"missing scope", otherToken, http.MethodPost, "/v1/administration/participants", createBody, http.StatusForbidden},
		{"wrong tenant", tenantToken, http.MethodPost, "/v1/administration/participants", createBody, http.StatusForbidden},
		{"JWT is not administration", jwtToken, http.MethodPost, "/v1/administration/participants", createBody, http.StatusForbidden},
		{"unknown field", validToken, http.MethodPost, "/v1/administration/participants", strings.Replace(createBody, `"title":"Alice"`, `"title":"Alice","unknown":true`, 1), http.StatusBadRequest},
		{"people target is not administration", validToken, http.MethodPost, "/v1/administration/participants", strings.Replace(createBody, `"target_ledger":"product"`, `"target_ledger":"people"`, 1), http.StatusBadRequest},
		{"invalid action", validToken, http.MethodPost, "/v1/administration/participants", strings.Replace(createBody, `"action":"create"`, `"action":"amend"`, 1), http.StatusBadRequest},
		{"missing participant id", validToken, http.MethodPost, "/v1/administration/participants", strings.Replace(createBody, `"id":"person:alice"`, `"id":""`, 1), http.StatusBadRequest},
		{"trailing JSON", validToken, http.MethodPost, "/v1/administration/participants", createBody + `{}`, http.StatusBadRequest},
		{"wrong method", validToken, http.MethodGet, "/v1/administration/participants", createBody, http.StatusNotFound},
		{"wrong path", validToken, http.MethodPost, "/v1/administration/other", createBody, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if tc.token != "" {
				request.Header.Set("Authorization", "Bearer "+tc.token)
			}
			response := httptest.NewRecorder()
			handle.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("status=%d, want=%d, body=%s", response.Code, tc.status, response.Body.String())
			}
			if tc.status == http.StatusOK {
				var op domain.Operation
				if json.Unmarshal(response.Body.Bytes(), &op) != nil || op.ID != "op:accepted" {
					t.Fatalf("unexpected response: %s", response.Body.String())
				}
			}
		})
	}
	if len(calls) != 2 {
		t.Fatalf("management called %d times, want 2", len(calls))
	}
	if calls[0] != (managedCall{manager: "grant:manager", target: "product", action: "create", participant: governance.Participant{ID: "person:alice", Title: "Alice"}}) {
		t.Fatalf("unexpected create dispatch: %+v", calls[0])
	}
	if calls[1] != (managedCall{manager: "grant:manager", target: "organisation", action: "revoke", participant: governance.Participant{ID: "person:alice"}}) {
		t.Fatalf("unexpected revoke dispatch: %+v", calls[1])
	}
}

func TestParticipantAdminRejectsNonAsymmetricVerifierAndManagementFailure(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{CredentialID: "credential:manager", Subject: "owner", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden-api", Scopes: []string{"people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, _ := auth.SignEd25519(principal, private)
	body := `{"manager_grant":"grant:manager","target_ledger":"product","action":"create","participant":{"id":"software:agent"}}`

	symmetric := ParticipantAdmin{Tenant: "garden", Verifier: auth.Verifier{Key: []byte("0123456789abcdef0123456789abcdef")}, Manage: func(context.Context, string, string, string, governance.Participant) (*domain.Operation, error) {
		t.Fatal("symmetric verifier reached management")
		return nil, nil
	}}
	request := httptest.NewRequest(http.MethodPost, "/v1/administration/participants", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	symmetric.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("symmetric verifier status=%d, want %d", response.Code, http.StatusNotFound)
	}

	organisationDisabled := ParticipantAdmin{Tenant: "garden", Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden-api", Now: func() time.Time { return now }}, Manage: func(context.Context, string, string, string, governance.Participant) (*domain.Operation, error) {
		t.Fatal("disabled target reached management")
		return nil, nil
	}}
	request = httptest.NewRequest(http.MethodPost, "/v1/administration/participants", strings.NewReader(strings.Replace(body, `"target_ledger":"product"`, `"target_ledger":"organisation"`, 1)))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	organisationDisabled.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("disabled Organisation target status=%d, want %d", response.Code, http.StatusBadRequest)
	}

	failing := ParticipantAdmin{Tenant: "garden", Verifier: auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden-api", Now: func() time.Time { return now }}, Manage: func(context.Context, string, string, string, governance.Participant) (*domain.Operation, error) {
		return nil, errors.New("denied")
	}}
	request = httptest.NewRequest(http.MethodPost, "/v1/administration/participants", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	failing.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("management failure status=%d, want %d", response.Code, http.StatusForbidden)
	}
}
