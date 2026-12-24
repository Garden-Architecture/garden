package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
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
	for _, named := range []bool{false, true} {
		label := "architecture"
		if named {
			label = "named"
		}
		t.Run(label, func(t *testing.T) { testParticipantAuthorityPostgres(t, named) })
	}
}

func testParticipantAuthorityPostgres(t *testing.T, named bool) {
	people, product := onboardingStore(t), onboardingStore(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	principal := auth.Principal{Subject: "owner:local", Participant: "person:owner", Tenant: "garden.architecture", Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Scopes: []string{"garden.genesis", "people.grant"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	ownerDir := ".garden-owner-architecture"
	if named {
		principal.Tenant = "garden.named.candidate"
		principal.Issuer = "local-garden-candidate-issuer"
		principal.Audience = "garden-local-candidate"
		ownerDir = ".garden-owner-named-candidate"
	}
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
	mux.Handle("/v1/administration/authority", api.AuthorityRead{Tenant: principal.Tenant, Verifier: verifier, Lookup: func(ctx context.Context, grant, id string) (*domain.Node, error) {
		p, _ := auth.FromContext(ctx)
		ok, err := governance.CheckGrant(ctx, people, grant, p.Participant, "manage", "product", clock())
		if err != nil || !ok {
			return nil, fmt.Errorf("denied")
		}
		pos, err := people.ResolveAsOf(ctx, domain.AsOf{})
		if err != nil {
			return nil, err
		}
		tx, err := people.OpenTx(ctx)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		return tx.GetNode(ctx, id, pos)
	}})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	dir := filepath.Join(t.TempDir(), ownerDir)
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
	// A new bounded renewal has distinct recorded identities and is idempotent
	// for an interrupted retry with the same attempt, without replacing the
	// original owner journal or binding.
	renewalName := "architecture-renewal-0123456789abcdef01234567.json"
	renewalBinding := "architecture-binding-0123456789abcdef01234567.json"
	renew := func() (string, string, error) {
		return setupScopedKeyParticipant(context.Background(), dir, server.URL, cert, "profile-pin", base64.StdEncoding.EncodeToString(participant), 7, private, now, renewalName, renewalBinding, []string{"ledger.plan", "ledger.apply", "ledger.read:product"}, "software:development-participant", "product:garden-architecture", []string{"GA-J03.2"}, []string{"F0", "F1"})
	}
	renewedGrant, renewedBinding, err := renew()
	if err != nil || renewedGrant == grant || renewedBinding != renewalBinding {
		t.Fatalf("renewal failed or reused original identity: %v", err)
	}
	retryGrant, retryBinding, err := renew()
	if err != nil || retryGrant != renewedGrant || retryBinding != renewedBinding {
		t.Fatalf("renewal retry did not reconcile the same identities: %v", err)
	}
	renewedState, err := loadNamedSetup(dir, renewalName)
	if err != nil || renewedState.CredentialID == state.CredentialID {
		t.Fatal("renewal did not establish a separate credential")
	}
	p.CredentialID = renewedState.CredentialID
	if err = governance.CheckCredential(context.Background(), people, p, "product", now); err != nil {
		t.Fatalf("renewed credential rejected: %v", err)
	}
	other := p
	other.Tenant = "garden.synthetic"
	if err = governance.CheckCredential(context.Background(), people, other, "product", now); err == nil {
		t.Fatal("credential accepted in different tenant")
	}
}
