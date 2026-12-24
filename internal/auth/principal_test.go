package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	fingerprint := sha256.Sum256(participant)
	p := Principal{CredentialID: "credential:fixture", Subject: "software:fixture", Participant: "participant:fixture", Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.apply"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(), KeyAlgorithm: ParticipantAlgorithmEd25519, KeyFingerprint: hex.EncodeToString(fingerprint[:])}
	revoked := false
	policy := AlgorithmPolicy{Version: "policy:participant", EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(time.Hour), ParticipantAlgorithms: []string{ParticipantAlgorithmEd25519}}
	v := Verifier{PublicKey: owner, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }, ParticipantChallenges: challenges, ParticipantKey: func(_ context.Context, claimed Principal, _ time.Time) (ParticipantKey, error) {
		if revoked || claimed.CredentialID != "credential:fixture" {
			return ParticipantKey{}, errors.New("denied")
		}
		key, err := NormalizeParticipantPublicKey(ParticipantAlgorithmEd25519, participant)
		if err != nil {
			return ParticipantKey{}, err
		}
		return key, nil
	}, ParticipantPolicy: func(context.Context, Principal, time.Time) (AlgorithmPolicy, error) {
		if revoked {
			return AlgorithmPolicy{}, errors.New("denied")
		}
		return policy, nil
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

func TestIssuerSignedTokenCannotBeMisclassifiedAsParticipantKey(t *testing.T) {
	issuerPublic, issuerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	participantPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	fingerprint := sha256.Sum256(participantPublic)
	principal := Principal{CredentialID: "credential:fixture", Subject: "software:fixture", Participant: "participant:fixture", Tenant: "tenant.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.apply"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), KeyAlgorithm: ParticipantAlgorithmEd25519, KeyFingerprint: hex.EncodeToString(fingerprint[:])}
	token, err := SignEd25519(principal, issuerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	verifier := Verifier{PublicKey: issuerPublic, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }, CheckCredential: func(_ context.Context, p Principal, _ time.Time) error {
		if p.AuthKind != AuthKindIssuer || p.AuthAlgorithm != "Ed25519" || p.KeyAlgorithm != "" || p.KeyFingerprint != "" {
			return errors.New("issuer token misclassified")
		}
		return nil
	}}
	ctx, err := verifier.Authenticate(context.Background(), token, "ledger.apply")
	if err != nil {
		t.Fatal(err)
	}
	verified, _ := FromContext(ctx)
	if verified.AuthKind != AuthKindIssuer || verified.AuthAlgorithm != "Ed25519" || verified.KeyAlgorithm != "" || verified.KeyFingerprint != "" {
		t.Fatalf("issuer-signed token retained participant metadata: %+v", verified)
	}
}
