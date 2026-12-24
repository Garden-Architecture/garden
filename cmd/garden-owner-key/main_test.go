package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
)

func TestKeyCreationNeverOverwritesAndRejectsUnsafePermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "owner")
	key, err := createKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := publicKey(dir)
	if err != nil || again != key {
		t.Fatalf("public key mismatch: %v", err)
	}
	if _, err := createKey(dir); err == nil {
		t.Fatal("existing key directory overwritten")
	}
	if err := os.Chmod(filepath.Join(dir, "issuer.key"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := publicKey(dir); err == nil {
		t.Fatal("unsafe private key accepted")
	}
}

func TestNamedOwnerProfileDoesNotSelectExistingAuthority(t *testing.T) {
	tenant, issuer, audience := ownerProfile(filepath.Join(t.TempDir(), ".garden-owner-named-candidate"))
	if tenant != "garden.named.candidate" || issuer != "local-garden-candidate-issuer" || audience != "garden-local-candidate" {
		t.Fatal("named owner profile identity mismatch")
	}
	if tenant, _, _ = ownerProfile(filepath.Join(t.TempDir(), ".garden-owner-named-INVALID")); tenant != "" {
		t.Fatal("invalid named profile fell back to an existing authority")
	}
}

func TestSignedCredentialIsScopedAndExpires(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "owner")
	encodedPublic, err := createKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := base64.StdEncoding.DecodeString(encodedPublic)
	now := time.Unix(1700000000, 0)
	p := auth.Principal{CredentialID: "cred:1", Subject: "software:test", Participant: "participant:test", Tenant: "synthetic", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.plan", "ledger.read:product"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Minute).Unix()}
	body, _ := json.Marshal(p)
	token, err := signRequest(dir, strings.NewReader(string(body)), now, false)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: public, Issuer: p.Issuer, Audience: p.Audience, Now: func() time.Time { return now }}
	if _, err := verifier.Authenticate(context.Background(), token, "ledger.read:product"); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Authenticate(context.Background(), token, "ledger.apply"); err == nil {
		t.Fatal("ungranted scope accepted")
	}
	p.Scopes = []string{"people.grant"}
	body, _ = json.Marshal(p)
	if _, err := signRequest(dir, strings.NewReader(string(body)), now, false); err == nil {
		t.Fatal("management scope accepted")
	}
	p.Scopes = []string{"ledger.plan"}
	p.ExpiresAt = now.Add(2 * time.Hour).Unix()
	body, _ = json.Marshal(p)
	if _, err := signRequest(dir, strings.NewReader(string(body)), now, false); err == nil {
		t.Fatal("excessive lifetime accepted")
	}
	if _, err := signRequest(dir, strings.NewReader(string(body)+strings.Repeat(" ", 8193)), now, false); err == nil {
		t.Fatal("oversized request accepted")
	}
	p.Scopes = []string{"people.grant"}
	p.ExpiresAt = now.Add(4 * time.Minute).Unix()
	body, _ = json.Marshal(p)
	admin, err := signRequest(dir, strings.NewReader(string(body)), now, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Authenticate(context.Background(), admin, "people.grant"); err != nil {
		t.Fatal(err)
	}
	p.Scopes = []string{"people.grant", "ledger.apply"}
	body, _ = json.Marshal(p)
	if _, err := signRequest(dir, strings.NewReader(string(body)), now, true); err == nil {
		t.Fatal("mixed administrative and participant scopes accepted")
	}
}

func TestArchitecturePlanSigningIsNarrowAndBounded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".garden-owner-architecture")
	encoded, err := createKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := base64.StdEncoding.DecodeString(encoded)
	now := time.Unix(1700000000, 0)
	principal := auth.Principal{CredentialID: "credential:architecture-plan-owner-0123456789abcdef01234567", Subject: "owner:local", Participant: "person:owner", Tenant: "garden.architecture", Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Scopes: []string{"ledger.plan"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix()}
	sign := func(p auth.Principal) (string, error) {
		b, _ := json.Marshal(p)
		return signArchitecturePlanRequest(dir, strings.NewReader(string(b)), now)
	}
	token, err := sign(principal)
	if err != nil {
		t.Fatal(err)
	}
	v := auth.Verifier{PublicKey: public, Issuer: principal.Issuer, Audience: principal.Audience, Now: func() time.Time { return now }}
	if _, err = v.Authenticate(context.Background(), token, "ledger.plan"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"ledger.read:product", "ledger.apply", "ledger.stage-material:product", "decision.approve"} {
		if _, err = v.Authenticate(context.Background(), token, scope); err == nil {
			t.Fatalf("unexpected scope %s", scope)
		}
	}
	for _, change := range []func(*auth.Principal){func(p *auth.Principal) { p.Scopes = []string{"ledger.plan", "ledger.apply"} }, func(p *auth.Principal) { p.Tenant = "garden.synthetic" }, func(p *auth.Principal) { p.Subject = "other" }, func(p *auth.Principal) { p.CredentialID = "credential:other" }, func(p *auth.Principal) { p.ExpiresAt = now.Add(15*time.Minute + time.Second).Unix() }} {
		p := principal
		change(&p)
		if _, err = sign(p); err == nil {
			t.Fatal("invalid plan principal accepted")
		}
	}
	raw, _ := json.Marshal(principal)
	if _, err = signArchitecturePlanRequest(filepath.Join(t.TempDir(), ".garden-owner"), strings.NewReader(string(raw)), now); err == nil {
		t.Fatal("synthetic profile accepted")
	}
}

func TestArchitectureImportSigningIsBounded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".garden-owner-architecture")
	encoded, err := createKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := base64.StdEncoding.DecodeString(encoded)
	now := time.Unix(1700000000, 0)
	p := auth.Principal{CredentialID: "credential:architecture-import-owner-0123456789abcdef01234567", Subject: "owner:local", Participant: "person:owner", Tenant: "garden.architecture", Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Scopes: []string{"ledger.stage-material:product", "ledger.apply", "ledger.read:product"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix()}
	sign := func(x auth.Principal) (string, error) {
		b, _ := json.Marshal(x)
		return signArchitectureImportRequest(dir, strings.NewReader(string(b)), now)
	}
	token, err := sign(p)
	if err != nil {
		t.Fatal(err)
	}
	v := auth.Verifier{PublicKey: public, Issuer: p.Issuer, Audience: p.Audience, Now: func() time.Time { return now }}
	for _, scope := range p.Scopes {
		if _, err = v.Authenticate(context.Background(), token, scope); err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range []string{"ledger.plan", "ledger.audit-identities:product", "decision.approve", "people.grant"} {
		if _, err = v.Authenticate(context.Background(), token, scope); err == nil {
			t.Fatalf("unexpected scope %s", scope)
		}
	}
	for _, mutate := range []func(*auth.Principal){func(p *auth.Principal) { p.Scopes = append(p.Scopes, "ledger.plan") }, func(p *auth.Principal) { p.Scopes = []string{"ledger.apply"} }, func(p *auth.Principal) { p.IssuedAt = now.Add(-time.Minute).Unix() }, func(p *auth.Principal) { p.Tenant = "garden.synthetic" }, func(p *auth.Principal) { p.CredentialID = "credential:other" }, func(p *auth.Principal) { p.ExpiresAt = now.Add(15*time.Minute + time.Second).Unix() }} {
		x := p
		mutate(&x)
		if _, err = sign(x); err == nil {
			t.Fatal("invalid import credential accepted")
		}
	}
}
