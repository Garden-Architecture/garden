package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"garden.local/architecture/internal/auth"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParticipantKeyAndProofAreBoundedAndNonDestructive(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "participant.key")
	public, err := create(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = create(key); err == nil {
		t.Fatal("existing participant key overwritten")
	}
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	challenge := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	b := binding{CredentialID: "cred:test", Subject: "service:test", Participant: "software:test", Tenant: "garden.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.read:product"}, EffectiveUntil: now.Add(2 * time.Minute).Unix()}
	data, _ := json.Marshal(b)
	config := filepath.Join(dir, "binding.json")
	if err = os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	token, err := proof(key, config, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: ed25519.PublicKey(raw), Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	ctx, err := verifier.Authenticate(context.Background(), token, "ledger.read:product")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := auth.FromContext(ctx)
	if !ok || p.ExpiresAt != b.EffectiveUntil || p.CredentialID != b.CredentialID {
		t.Fatal("proof extends binding")
	}
	if _, err = proof(key, config, challenge, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired binding minted proof")
	}
	if err = os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = proof(key, config, challenge, now); err == nil {
		t.Fatal("unsafe key permissions accepted")
	}
}
