package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/genesis"
	"garden.local/architecture/internal/governance"
)

func TestOrganisationOnboardingOwnerToolPostgresTLS(t *testing.T) {
	people := onboardingStore(t)
	base, err := os.MkdirTemp("", "garden-org-owner-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	// The unique fixture directory is retained; no fixed path is removed.
	dir := filepath.Join(base, ".garden-owner-named-candidate")
	if _, err = createKey(dir); err != nil {
		t.Fatal(err)
	}
	private, err := readKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	clock := func() time.Time { return now }
	principal := auth.Principal{Subject: "owner:local", Participant: "person:owner", Tenant: "garden.named.candidate", Issuer: "local-garden-candidate-issuer", Audience: "garden-local-candidate", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: start.Add(-time.Minute).Unix(), ExpiresAt: start.Add(3 * time.Hour).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: clock}
	ctx, err := verifier.Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = genesis.Establish(ctx, people, genesis.Spec{TenantID: principal.Tenant, LedgerID: "people", OwnerID: principal.Participant, AuthorityUntil: start.Add(time.Hour)}, clock); err != nil {
		t.Fatal(err)
	}
	now = start.Add(2 * time.Hour)
	mutations := 0
	handler := api.OrganisationOnboardingAdmin{Tenant: principal.Tenant, Verifier: verifier, Apply: func(c context.Context, r governance.OrganisationOnboarding, s string) (*domain.Operation, error) {
		mutations++
		return governance.OnboardOrganisationManager(c, people, principal.Tenant, public, r, s, clock)
	}, Inspect: func(c context.Context, r governance.OrganisationOnboarding, s string) (string, *domain.Operation, error) {
		return governance.InspectOrganisationOnboarding(c, people, principal.Tenant, public, r, s, clock)
	}}
	lostResponse := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/administration/organisation-onboarding" && r.URL.RawQuery == "" && !lostResponse {
			recorded := httptest.NewRecorder()
			handler.ServeHTTP(recorded, r)
			if recorded.Code == http.StatusOK {
				lostResponse = true
				conn, _, e := w.(http.Hijacker).Hijack()
				if e == nil {
					_ = conn.Close()
				}
				return
			}
			w.WriteHeader(recorded.Code)
			_, _ = w.Write(recorded.Body.Bytes())
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	request := governance.OrganisationOnboarding{Version: "1", Tenant: principal.Tenant, PeopleLedger: "people", Owner: principal.Participant, Target: "organisation", ManagerGrant: "grant:organisation-owner", RequestID: "0123456789abcdef0123456789abcdef", IssuedAt: now, RequestExpires: now.Add(10 * time.Minute), ManagerExpires: now.Add(24 * time.Hour)}
	raw, _ := json.Marshal(request)
	signature, err := signOrganisationOnboarding(dir, bytes.NewReader(raw), now)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]interface{}{"request": request, "signature": signature})
	invoke := func(endpoint string) []byte {
		t.Helper()
		envelope, _ := json.Marshal(adminCallRequest{Service: server.URL, CertificateFile: cert, Endpoint: endpoint, Tenant: principal.Tenant, Issuer: principal.Issuer, Audience: principal.Audience, Subject: principal.Subject, Participant: principal.Participant, Payload: payload})
		result, e := callAdmin(context.Background(), private, bytes.NewReader(envelope), now)
		if e != nil {
			t.Fatal(e)
		}
		return result
	}
	var before map[string]interface{}
	if err = json.Unmarshal(invoke("/v1/administration/organisation-onboarding?mode=inspect"), &before); err != nil || before["state"] != "unknown" {
		t.Fatalf("pre-dispatch: %v %v", before, err)
	}
	digest := sha256.Sum256(server.Certificate().Raw)
	fingerprint := hex.EncodeToString(digest[:])
	_, _, err = ownerOrganisationOnboarding(context.Background(), dir, server.URL, cert, fingerprint, bytes.NewReader(raw), private, now)
	if err == nil || !lostResponse {
		t.Fatalf("expected lost response after commit: %v", err)
	}
	now = now.Add(20 * time.Minute)
	state, again, err := ownerOrganisationOnboarding(context.Background(), dir, server.URL, cert, fingerprint, bytes.NewReader(raw), private, now)
	if err != nil || state != "committed" || again == nil || again.ID == "" || mutations != 1 {
		t.Fatalf("journal recovery: state=%s mutations=%d err=%v", state, mutations, err)
	}
	var after map[string]interface{}
	if err = json.Unmarshal(invoke("/v1/administration/organisation-onboarding?mode=inspect"), &after); err != nil || after["state"] != "committed" {
		t.Fatalf("post-expiry inspection: %v %v", after, err)
	}
}
