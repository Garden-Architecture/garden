package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAsymmetricCredentialVerificationFailsClosed(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	principal := Principal{Subject: "service:fixture", Participant: "software:fixture", Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.read:product"}, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	verifier := Verifier{PublicKey: pub, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	if _, err = verifier.Authenticate(context.Background(), token, "ledger.read:product"); err != nil {
		t.Fatal(err)
	}
	if _, err = verifier.Authenticate(context.Background(), token, "ledger.apply"); err == nil {
		t.Fatal("missing scope accepted")
	}
	if _, err = (Verifier{Key: pub, PublicKey: pub, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}).Authenticate(context.Background(), token, "ledger.read:product"); err == nil {
		t.Fatal("ambiguous verifier accepted")
	}
	body := strings.Split(token, ".")[0]
	mac := hmac.New(sha256.New, pub)
	mac.Write([]byte(body))
	forged := body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err = verifier.Authenticate(context.Background(), forged, "ledger.read:product"); err == nil {
		t.Fatal("public key used as HMAC secret")
	}
	verifier.Now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err = verifier.Authenticate(context.Background(), token, "ledger.read:product"); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestParticipantProofRequiresBoundKeyAndShortLifetime(t *testing.T) {
	owner, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	participant, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, attacker, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	challenges := NewChallenges(func() time.Time { return now })
	p := Principal{CredentialID: "credential:fixture", Subject: "software:fixture", Participant: "participant:fixture", Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.apply"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}
	revoked := false
	v := Verifier{PublicKey: owner, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }, ParticipantChallenges: challenges, ParticipantKey: func(_ context.Context, claimed Principal, _ time.Time) (ed25519.PublicKey, error) {
		if revoked || claimed.CredentialID != "credential:fixture" {
			return nil, errors.New("denied")
		}
		return participant, nil
	}, CheckCredential: func(_ context.Context, claimed Principal, _ time.Time) error {
		if revoked || claimed.Participant != "participant:fixture" || len(claimed.Scopes) != 1 || claimed.Scopes[0] != "ledger.apply" {
			return errors.New("denied")
		}
		return nil
	}}
	sign := func(pr Principal, key ed25519.PrivateKey) string {
		challenge, e := challenges.Issue()
		if e != nil {
			t.Fatal(e)
		}
		pr.Challenge = challenge
		token, e := SignEd25519(pr, key)
		if e != nil {
			t.Fatal(e)
		}
		return token
	}
	valid := sign(p, private)
	if _, err = v.Authenticate(context.Background(), valid, "ledger.apply"); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Authenticate(context.Background(), valid, "ledger.apply"); err == nil {
		t.Fatal("replayed proof accepted")
	}
	beforeRestart := sign(p, private)
	v.ParticipantChallenges = NewChallenges(func() time.Time { return now })
	if _, err = v.Authenticate(context.Background(), beforeRestart, "ledger.apply"); err == nil {
		t.Fatal("pre-restart proof accepted")
	}
	v.ParticipantChallenges = challenges
	if _, err = v.Authenticate(context.Background(), sign(p, attacker), "ledger.apply"); err == nil {
		t.Fatal("unbound signer accepted")
	}
	extended := p
	extended.ExpiresAt = now.Add(6 * time.Minute).Unix()
	if _, err = v.Authenticate(context.Background(), sign(extended, private), "ledger.apply"); err == nil {
		t.Fatal("long-lived proof accepted")
	}
	elevated := p
	elevated.Scopes = []string{"people.grant"}
	if _, err = v.Authenticate(context.Background(), sign(elevated, private), "people.grant"); err == nil {
		t.Fatal("scope escalation accepted")
	}
	impersonated := p
	impersonated.Participant = "person:owner"
	if _, err = v.Authenticate(context.Background(), sign(impersonated, private), "ledger.apply"); err == nil {
		t.Fatal("impersonation accepted")
	}
	revoked = true
	if _, err = v.Authenticate(context.Background(), valid, "ledger.apply"); err == nil {
		t.Fatal("revoked key accepted")
	}
}
