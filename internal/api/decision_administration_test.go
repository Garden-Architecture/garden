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

func decisionAdminTestToken(t *testing.T, now time.Time, scope string) (ed25519.PublicKey, auth.Verifier, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.Principal{CredentialID: "owner:administration", Subject: "owner:local", Participant: "person:owner", Tenant: "garden", Issuer: "issuer", Audience: "garden-api", Scopes: []string{scope}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden-api", Now: func() time.Time { return now }}
	return public, verifier, token
}

func decisionAdminPost(t *testing.T, handler http.Handler, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestDecisionObservationAdministrationRequiresOptIn(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	_, verifier, token := decisionAdminTestToken(t, now, "people.grant")

	grantBody := `{"manager_grant":"grant:decision-manager","action":"create","grant":{"id":"grant:observe-decision-one","subject":"software:reader","permission":"observe-decision","target_ledger":"decision","effective_from":"2026-12-24T09:00:00Z","effective_until":"2026-12-24T11:00:00Z","target_resource":"decision:one","policy_version":"garden.decision.observe.v1","purpose":"exact-review"}}`
	grantCalls := 0
	grantManage := func(_ context.Context, manager, action string, grant governance.Grant) (*domain.Operation, error) {
		grantCalls++
		if manager != "grant:decision-manager" || action != "create" || grant.ID != "grant:observe-decision-one" || grant.Permission != "observe-decision" || grant.TargetLedger != "decision" || grant.TargetResource != "decision:one" || grant.PolicyVersion != governance.DecisionObservationPolicyVersion || grant.Purpose != "exact-review" || len(grant.AllowedResources) != 0 || len(grant.AllowedIncrements) != 0 {
			t.Fatalf("unexpected Decision grant management request: %+v", grant)
		}
		return &domain.Operation{ID: "op:grant"}, nil
	}
	disabledGrant := GrantAdmin{Tenant: "garden", Verifier: verifier, Manage: grantManage}
	if rec := decisionAdminPost(t, disabledGrant, "/v1/administration/grants", token, grantBody); rec.Code != http.StatusBadRequest || grantCalls != 0 {
		t.Fatalf("Decision grant accepted without opt-in: status=%d calls=%d", rec.Code, grantCalls)
	}
	enabledGrant := GrantAdmin{Tenant: "garden", Verifier: verifier, AllowDecision: true, Manage: grantManage}
	if rec := decisionAdminPost(t, enabledGrant, "/v1/administration/grants", token, grantBody); rec.Code != http.StatusOK || grantCalls != 1 {
		t.Fatalf("Decision grant rejected with opt-in: status=%d calls=%d body=%s", rec.Code, grantCalls, rec.Body.String())
	}

	credentialBody := `{"manager_grant":"grant:decision-manager","target_ledger":"decision","action":"issue","credential":{"id":"credential:observe-decision-one","subject":"software:reader","participant":"software:reader","issuer":"local-synthetic-issuer","audience":"garden-local-synthetic","scopes":["ledger.observe-decision:decision"],"effective_from":"2026-12-24T09:00:00Z","effective_until":"2026-12-24T11:00:00Z"}}`
	credentialCalls := 0
	credentialManage := func(_ context.Context, manager, target, action string, credential governance.Credential) (*domain.Operation, error) {
		credentialCalls++
		if manager != "grant:decision-manager" || target != "decision" || action != "issue" || credential.ID != "credential:observe-decision-one" || len(credential.AllowedScopes) != 1 || credential.AllowedScopes[0] != "ledger.observe-decision:decision" {
			t.Fatalf("unexpected Decision credential management request: %+v", credential)
		}
		return &domain.Operation{ID: "op:credential"}, nil
	}
	disabledCredential := CredentialAdmin{Tenant: "garden", Verifier: verifier, Manage: credentialManage}
	if rec := decisionAdminPost(t, disabledCredential, "/v1/administration/credentials", token, credentialBody); rec.Code != http.StatusBadRequest || credentialCalls != 0 {
		t.Fatalf("Decision credential accepted without opt-in: status=%d calls=%d", rec.Code, credentialCalls)
	}
	enabledCredential := CredentialAdmin{Tenant: "garden", Verifier: verifier, AllowDecision: true, Manage: credentialManage}
	if rec := decisionAdminPost(t, enabledCredential, "/v1/administration/credentials", token, credentialBody); rec.Code != http.StatusOK || credentialCalls != 1 {
		t.Fatalf("Decision credential rejected with opt-in: status=%d calls=%d body=%s", rec.Code, credentialCalls, rec.Body.String())
	}

	connectionBody := `{"manager_grant":"grant:decision-manager","action":"issue","connection":{"id":"connection:observe-decision-one","participant":"software:reader","target_ledger":"decision","purpose":"exact-review","actions":["read"],"effective_from":"2026-12-24T09:00:00Z","effective_until":"2026-12-24T11:00:00Z"}}`
	connectionCalls := 0
	connectionManage := func(_ context.Context, manager, action string, connection governance.Connection) (*domain.Operation, error) {
		connectionCalls++
		if manager != "grant:decision-manager" || action != "issue" || connection.ID != "connection:observe-decision-one" || connection.TargetLedger != "decision" || connection.Purpose != "exact-review" || len(connection.Actions) != 1 || connection.Actions[0] != "read" {
			t.Fatalf("unexpected Decision connection management request: %+v", connection)
		}
		return &domain.Operation{ID: "op:connection"}, nil
	}
	disabledConnection := ConnectionAdmin{Tenant: "garden", Verifier: verifier, Manage: connectionManage}
	if rec := decisionAdminPost(t, disabledConnection, "/v1/administration/connections", token, connectionBody); rec.Code != http.StatusBadRequest || connectionCalls != 0 {
		t.Fatalf("Decision connection accepted without opt-in: status=%d calls=%d", rec.Code, connectionCalls)
	}
	enabledConnection := ConnectionAdmin{Tenant: "garden", Verifier: verifier, AllowDecision: true, Manage: connectionManage}
	if rec := decisionAdminPost(t, enabledConnection, "/v1/administration/connections", token, connectionBody); rec.Code != http.StatusOK || connectionCalls != 1 {
		t.Fatalf("Decision connection rejected with opt-in: status=%d calls=%d body=%s", rec.Code, connectionCalls, rec.Body.String())
	}
	productConnectionBody := strings.Replace(connectionBody, `"target_ledger":"decision"`, `"target_ledger":"product"`, 1)
	productConnection := ConnectionAdmin{Tenant: "garden", Verifier: verifier, Manage: func(_ context.Context, manager, action string, connection governance.Connection) (*domain.Operation, error) {
		connectionCalls++
		if manager != "grant:decision-manager" || action != "issue" || connection.TargetLedger != "product" || connection.Purpose != "exact-review" || len(connection.Actions) != 1 || connection.Actions[0] != "read" {
			t.Fatalf("unexpected Product connection management request: %+v", connection)
		}
		return &domain.Operation{ID: "op:product-connection"}, nil
	}}
	if rec := decisionAdminPost(t, productConnection, "/v1/administration/connections", token, productConnectionBody); rec.Code != http.StatusOK || connectionCalls != 2 {
		t.Fatalf("Product connection regressed without Decision opt-in: status=%d calls=%d", rec.Code, connectionCalls)
	}
}

func TestDecisionTargetDoesNotBroadenOtherAdministration(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	_, verifier, peopleToken := decisionAdminTestToken(t, now, "people.grant")
	_, approveVerifier, approveToken := decisionAdminTestToken(t, now, "decision.approve")

	participant := ParticipantAdmin{Tenant: "garden", Verifier: verifier, AllowOrganisation: true, Manage: func(context.Context, string, string, string, governance.Participant) (*domain.Operation, error) {
		t.Fatal("Decision participant target reached management")
		return nil, nil
	}}
	if rec := decisionAdminPost(t, participant, "/v1/administration/participants", peopleToken, `{"manager_grant":"grant:decision-manager","target_ledger":"decision","action":"create","participant":{"id":"software:reader"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("Decision participant target status=%d, want %d", rec.Code, http.StatusBadRequest)
	}

	policy := AuthenticationPolicyAdmin{Tenant: "garden", Verifier: verifier, AllowOrganisation: true, Manage: func(context.Context, string, string, string, string, string, auth.AlgorithmPolicy) (*domain.Operation, error) {
		t.Fatal("Decision authentication policy target reached management")
		return nil, nil
	}}
	if rec := decisionAdminPost(t, policy, "/v1/administration/authentication-policies", peopleToken, `{"manager_grant":"grant:decision-manager","target_ledger":"decision","action":"issue","policy":{"id":"policy:decision","issuer":"issuer"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("Decision authentication policy target status=%d, want %d", rec.Code, http.StatusBadRequest)
	}

	approval := ApprovalAdmin{Tenant: "garden", Verifier: approveVerifier, AllowOrganisation: true, Approve: func(context.Context, ApprovalRequest) (*domain.Operation, error) {
		t.Fatal("Decision approval target reached approval")
		return nil, nil
	}}
	if rec := decisionAdminPost(t, approval, "/v1/administration/approvals", approveToken, `{"approval_grant":"grant:approver","target_ledger":"decision","decision_id":"decision:one","plan_id":"plan:one","plan_hash":"sha256:one","executor":"person:executor","execution_grant":"grant:execute"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("Decision approval target status=%d, want %d", rec.Code, http.StatusBadRequest)
	}
}
