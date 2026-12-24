package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/governance"
)

func TestOrganisationOnboardingSignsOnlyExactOwnerScope(t *testing.T) {
	base, err := os.MkdirTemp("", "garden-onboarding-signer-test-")
	if err != nil {
		t.Fatal(err)
	}
	// Retain this unique test directory: no fixed temporary path is removed.
	dir := filepath.Join(base, ".garden-owner-named-candidate")
	encoded, err := createKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	r := governance.OrganisationOnboarding{Version: "1", Tenant: "garden.named.candidate", PeopleLedger: "people", Owner: "person:owner", Target: "organisation", ManagerGrant: "grant:org-manager", RequestID: "0123456789abcdef0123456789abcdef", IssuedAt: now, RequestExpires: now.Add(time.Minute), ManagerExpires: now.Add(time.Hour)}
	body, _ := json.Marshal(r)
	signature, err := signOrganisationOnboarding(dir, bytes.NewReader(body), now)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		t.Fatal(err)
	}
	message, _ := governance.OrganisationOnboardingMessage(r)
	if !ed25519.Verify(pub, message, sig) {
		t.Fatal("signature did not bind the request")
	}
	r.Target = "product"
	body, _ = json.Marshal(r)
	if _, err := signOrganisationOnboarding(dir, bytes.NewReader(body), now); err == nil {
		t.Fatal("signed a Product grant")
	}
	p := auth.Principal{CredentialID: "credential:owner-org", Subject: "owner:local", Participant: "person:owner", Tenant: "garden.named.candidate", Issuer: "local-garden-candidate-issuer", Audience: "garden-local-candidate", Scopes: []string{"ledger.plan", "ledger.read:organisation"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	body, _ = json.Marshal(p)
	token, err := signOrganisationCredential(dir, bytes.NewReader(body), now)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: pub, Issuer: p.Issuer, Audience: p.Audience, Now: func() time.Time { return now }}
	if _, err = verifier.Authenticate(context.Background(), token, "ledger.read:organisation"); err != nil {
		t.Fatal(err)
	}
	p.Scopes = []string{"ledger.read:product"}
	body, _ = json.Marshal(p)
	if _, err = signOrganisationCredential(dir, bytes.NewReader(body), now); err == nil {
		t.Fatal("signed Product read authority through Organisation credential")
	}
}
