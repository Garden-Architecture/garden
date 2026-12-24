package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/ledgeridentity"
	"garden.local/architecture/internal/organisationledger"
	"garden.local/architecture/internal/store"
)

func TestOrganisationOnboardingOwnerAndConcurrency(t *testing.T) {
	_, dsn := database(t)
	people, err := store.NewPostgresStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer people.Close()
	_, orgDSN := database(t)
	org, err := store.NewPostgresStore(orgDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer org.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	clock := func() time.Time { return now }
	verifier := auth.Verifier{PublicKey: pub, Issuer: "issuer", Audience: "garden", Now: clock}
	principal := auth.Principal{Subject: "person:owner", Participant: "person:owner", Tenant: "tenant", Issuer: "issuer", Audience: "garden", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: start.Add(-time.Minute).Unix(), ExpiresAt: start.Add(3 * time.Hour).Unix()}
	token, err := auth.SignEd25519(principal, priv)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := verifier.Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = genesis.Establish(ctx, people, genesis.Spec{TenantID: "tenant", LedgerID: "people", OwnerID: principal.Participant, AuthorityUntil: start.Add(time.Hour)}, clock); err != nil {
		t.Fatal(err)
	}
	now = start.Add(2 * time.Hour)
	request := governance.OrganisationOnboarding{Version: "1", Tenant: "tenant", PeopleLedger: "people", Owner: "person:owner", Target: "organisation", ManagerGrant: "grant:organisation-manager", RequestID: "0123456789abcdef0123456789abcdef", IssuedAt: now, RequestExpires: now.Add(10 * time.Minute), ManagerExpires: now.Add(24 * time.Hour)}
	message, err := governance.OrganisationOnboardingMessage(request)
	if err != nil {
		t.Fatal(err)
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, message))
	tampered := request
	tampered.Target = "product"
	if _, err = governance.OnboardOrganisationManager(ctx, people, "tenant", pub, tampered, signature, clock); err == nil {
		t.Fatal("accepted altered target")
	}
	wrong := request
	wrong.ManagerGrant = "grant:other"
	if _, err = governance.OnboardOrganisationManager(ctx, people, "tenant", pub, wrong, signature, clock); err == nil {
		t.Fatal("accepted altered grant")
	}
	expired := request
	expired.RequestExpires = now.Add(-time.Second)
	expiredMessage, _ := governance.OrganisationOnboardingMessage(expired)
	expiredSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, expiredMessage))
	if _, err = governance.OnboardOrganisationManager(ctx, people, "tenant", pub, expired, expiredSig, clock); err == nil {
		t.Fatal("accepted expired request")
	}
	foundationServer := httptest.NewServer(&foundation.OrganisationHandler{Verifier: verifier, People: people, Target: org, Tenant: "tenant", Owner: "person:owner", ManagerID: request.ManagerGrant, Now: clock})
	defer foundationServer.Close()
	bind := func() int {
		t.Helper()
		req, e := http.NewRequest("POST", foundationServer.URL+"/v1/administration/organisation-foundation", bytes.NewReader([]byte("{}")))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if status := bind(); status == http.StatusOK {
		t.Fatal("bound Organisation before manager authority")
	}
	handler := api.OrganisationOnboardingAdmin{Tenant: "tenant", Verifier: verifier, Apply: func(ctx context.Context, r governance.OrganisationOnboarding, s string) (*domain.Operation, error) {
		return governance.OnboardOrganisationManager(ctx, people, "tenant", pub, r, s, clock)
	}, Inspect: func(ctx context.Context, r governance.OrganisationOnboarding, s string) (string, *domain.Operation, error) {
		return governance.InspectOrganisationOnboarding(ctx, people, "tenant", pub, r, s, clock)
	}}
	server := httptest.NewServer(handler)
	defer server.Close()
	call := func(mode string) (int, map[string]interface{}) {
		t.Helper()
		raw, _ := json.Marshal(map[string]interface{}{"request": request, "signature": signature})
		req, e := http.NewRequest("POST", server.URL+"/v1/administration/organisation-onboarding"+mode, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		var result map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&result)
		return resp.StatusCode, result
	}
	if status, value := call("?mode=inspect"); status != 200 || value["state"] != "unknown" {
		t.Fatalf("pre-dispatch outcome: %d %v", status, value)
	}
	other := principal
	other.Subject = "person:other"
	other.Participant = "person:other"
	otherToken, err := auth.SignEd25519(other, priv)
	if err != nil {
		t.Fatal(err)
	}
	otherBody, _ := json.Marshal(map[string]interface{}{"request": request, "signature": signature})
	otherReq, err := http.NewRequest("POST", server.URL+"/v1/administration/organisation-onboarding", bytes.NewReader(otherBody))
	if err != nil {
		t.Fatal(err)
	}
	otherReq.Header.Set("Authorization", "Bearer "+otherToken)
	otherResponse, err := http.DefaultClient.Do(otherReq)
	if err != nil {
		t.Fatal(err)
	}
	otherResponse.Body.Close()
	if otherResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("non-owner onboarding: %d", otherResponse.StatusCode)
	}
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _ := call("")
			results <- status
		}()
	}
	wg.Wait()
	close(results)
	success := 0
	for status := range results {
		if status == http.StatusOK {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("expected one concurrent effect, got %d", success)
	}
	if ok, err := governance.CheckGrant(ctx, people, request.ManagerGrant, request.Owner, "manage", "organisation", now); err != nil || !ok {
		t.Fatalf("Organisation grant unavailable: %v %v", ok, err)
	}
	if status := bind(); status != http.StatusOK {
		t.Fatalf("Organisation foundation: %d", status)
	}
	if err := ledgeridentity.Require(ctx, org, ledgeridentity.Identity{Tenant: "tenant", Ledger: "organisation", Validator: organisationledger.ValidatorID}); err != nil {
		t.Fatal(err)
	}
	if status := bind(); status != http.StatusOK {
		t.Fatalf("idempotent identity verification: %d", status)
	}
	if ok, _ := governance.CheckGrant(ctx, people, request.ManagerGrant, request.Owner, "manage", "product", now); ok {
		t.Fatal("Organisation grant conferred Product authority")
	}
	grantHandler := api.GrantAdmin{Tenant: "tenant", Verifier: verifier, AllowOrganisation: true, Manage: func(c context.Context, manager, action string, g governance.Grant) (*domain.Operation, error) {
		return governance.ManageGrant(c, people, "tenant", manager, action, g, clock)
	}}
	grantServer := httptest.NewServer(grantHandler)
	defer grantServer.Close()
	grantCall := func(target string) int {
		t.Helper()
		body, _ := json.Marshal(map[string]interface{}{"manager_grant": request.ManagerGrant, "action": "create", "grant": map[string]interface{}{"id": "grant:delegated-" + target, "subject": "person:reader", "permission": "observe", "target_ledger": target, "effective_from": now.Add(-time.Minute), "effective_until": now.Add(time.Hour)}})
		req, e := http.NewRequest("POST", grantServer.URL+"/v1/administration/grants", bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if status := grantCall("organisation"); status != http.StatusOK {
		t.Fatalf("Organisation manager could not delegate scoped observation: %d", status)
	}
	if status := grantCall("product"); status == http.StatusOK {
		t.Fatal("Organisation manager delegated Product authority")
	}
	if _, err = governance.OnboardOrganisationManager(ctx, people, "tenant", pub, request, signature, clock); err == nil {
		t.Fatal("replayed onboarding")
	}
	now = now.Add(20 * time.Minute)
	server.Close()
	server = httptest.NewServer(handler)
	defer server.Close()
	if status, value := call("?mode=inspect"); status != 200 || value["state"] != "committed" || value["operation"] == nil {
		t.Fatalf("receipt after restart and request expiry: %d %v", status, value)
	} else if operation, ok := value["operation"].(map[string]interface{}); !ok {
		t.Fatal("invalid operation receipt")
	} else if evidence, ok := operation["authorization"].(map[string]interface{}); !ok || evidence["kind"] != "owner-onboarding" || evidence["reference"] != request.RequestID {
		t.Fatalf("missing owner authority evidence: %v", operation)
	}
}
