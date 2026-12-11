package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
	"garden.local/architecture/internal/foundation"
	"garden.local/architecture/internal/governance"
)

func TestArchitectureParticipantAuthorityPostgres(t *testing.T) {
	people, product := onboardingStore(t), onboardingStore(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	principal := auth.Principal{Subject: "owner:local", Participant: "person:owner", Tenant: "garden.architecture", Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: clock}
	ctx, err := verifier.Authenticate(context.Background(), token, "garden.genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = foundation.EstablishLocalFoundation(ctx, people, product, principal.Tenant, principal.Participant, "grant:owner-manager", clock); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/administration/grants", api.GrantAdmin{Tenant: principal.Tenant, Verifier: verifier, Manage: func(ctx context.Context, id, action string, g governance.Grant) (*domain.Operation, error) {
		return governance.ManageGrant(ctx, people, principal.Tenant, id, action, g, clock)
	}})
	mux.Handle("/v1/administration/credentials", api.CredentialAdmin{Tenant: principal.Tenant, Verifier: verifier, Manage: func(ctx context.Context, id, target, action string, c governance.Credential) (*domain.Operation, error) {
		return governance.ManageCredential(ctx, people, principal.Tenant, id, target, action, c, clock)
	}})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	dir := filepath.Join(t.TempDir(), ".garden-owner-architecture")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	participant, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	grant, binding, err := setupScopedKeyParticipant(context.Background(), dir, server.URL, cert, "profile-pin", base64.StdEncoding.EncodeToString(participant), 7, private, now, "participant.json", "binding.json", []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, "software:development-participant", "product:garden-architecture", []string{"GA-J03.2"}, []string{"F0", "F1"})
	if err != nil {
		t.Fatal(err)
	}
	if grant == "" || binding != "binding.json" {
		t.Fatal("binding missing")
	}
	state, err := loadNamedSetup(dir, "participant.json")
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{CredentialID: state.CredentialID, Subject: "software:local-participant", Participant: "software:development-participant", Tenant: principal.Tenant, Issuer: principal.Issuer, Audience: principal.Audience, Scopes: []string{"ledger.read:product"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(4 * time.Minute).Unix()}
	if err = governance.CheckCredential(context.Background(), people, p, "product", now); err != nil {
		t.Fatalf("operational credential rejected: %v", err)
	}
	other := p
	other.Tenant = "garden.synthetic"
	if err = governance.CheckCredential(context.Background(), people, other, "product", now); err == nil {
		t.Fatal("credential accepted in different tenant")
	}
}
