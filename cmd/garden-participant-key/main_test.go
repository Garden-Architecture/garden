package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
)

func TestParticipantKeyAndProofAreBoundedAndNonDestructive(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "participant.key")
	public, fingerprint, err := create(key, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = create(key, ""); err == nil {
		t.Fatal("existing participant key overwritten")
	}
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	challenges := auth.NewChallenges(func() time.Time { return now })
	challenge, err := challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	b := binding{CredentialID: "cred:test", Subject: "service:test", Participant: "software:test", Tenant: "garden.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.read:product"}, EffectiveUntil: now.Add(2 * time.Minute).Unix(), Algorithm: auth.ParticipantAlgorithmEd25519, Fingerprint: fingerprint}
	data, _ := json.Marshal(b)
	config := filepath.Join(dir, "binding.json")
	if err = os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	token, err := proof(key, config, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	policy := auth.AlgorithmPolicy{Version: "policy:participant", EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(time.Hour), ParticipantAlgorithms: []string{auth.ParticipantAlgorithmEd25519}}
	normalized, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, raw)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: issuerPublic, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }, ParticipantChallenges: challenges, ParticipantPolicy: func(context.Context, auth.Principal, time.Time) (auth.AlgorithmPolicy, error) {
		return policy, nil
	}, ParticipantKey: func(context.Context, auth.Principal, time.Time) (auth.ParticipantKey, error) {
		return normalized, nil
	}}
	ctx, err := verifier.Authenticate(context.Background(), token, "ledger.read:product")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := auth.FromContext(ctx)
	if !ok || p.ExpiresAt != b.EffectiveUntil || p.CredentialID != b.CredentialID || p.AuthKind != auth.AuthKindParticipantKey || p.KeyAlgorithm != b.Algorithm || p.KeyFingerprint != b.Fingerprint {
		t.Fatal("proof does not match binding")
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

func TestParticipantMLDSA65KeyAndProof(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "participant.key")
	public, fingerprint, err := create(key, auth.ParticipantAlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmMLDSA65, raw)
	if err != nil || normalized.Fingerprint != fingerprint {
		t.Fatal("ML-DSA-65 public key mismatch")
	}
	now := time.Unix(1700000000, 0)
	challenges := auth.NewChallenges(func() time.Time { return now })
	challenge, err := challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	b := binding{CredentialID: "cred:test", Subject: "service:test", Participant: "software:test", Tenant: "garden.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.read:product"}, EffectiveUntil: now.Add(2 * time.Minute).Unix(), Algorithm: auth.ParticipantAlgorithmMLDSA65, Fingerprint: fingerprint}
	data, _ := json.Marshal(b)
	config := filepath.Join(dir, "binding.json")
	if err = os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	token, err := proof(key, config, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	issuerPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := auth.AlgorithmPolicy{Version: "policy:participant", EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(time.Hour), ParticipantAlgorithms: []string{auth.ParticipantAlgorithmMLDSA65}}
	verifier := auth.Verifier{PublicKey: issuerPublic, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }, ParticipantChallenges: challenges, ParticipantPolicy: func(context.Context, auth.Principal, time.Time) (auth.AlgorithmPolicy, error) {
		return policy, nil
	}, ParticipantKey: func(context.Context, auth.Principal, time.Time) (auth.ParticipantKey, error) {
		return normalized, nil
	}}
	if _, err = verifier.Authenticate(context.Background(), token, "ledger.read:product"); err != nil {
		t.Fatalf("ML-DSA-65 participant proof rejected: %v", err)
	}
}

func TestParticipantKeySelectsIndependentScopedObservationCredentials(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "participant.key")
	public, fingerprint, err := create(key, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := auth.NormalizeParticipantPublicKey(auth.ParticipantAlgorithmEd25519, raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	scoped := scopedObservationBinding{
		Version:              scopedObservationBindingVersion,
		Tenant:               "garden.test",
		Participant:          "software:reader",
		Subject:              "software:reader",
		Issuer:               "issuer",
		Audience:             "garden",
		Purpose:              "exact-review-observation",
		Expires:              now.Add(10 * time.Minute).Unix(),
		Algorithm:            auth.ParticipantAlgorithmEd25519,
		Fingerprint:          fingerprint,
		ParticipantPublicKey: public,
		Product: scopedObservationTargetBinding{
			TargetLedger:   "product",
			CredentialID:   "credential:observe-product-test",
			ConnectionID:   "connection:observe-product-test",
			GrantID:        "grant:observe-product-test",
			Scopes:         []string{"ledger.observe-product:product"},
			TargetResource: "product:gate",
			PolicyVersion:  "garden.product.observe.v2",
		},
		Organisation: scopedObservationTargetBinding{
			TargetLedger:   "organisation",
			CredentialID:   "credential:observe-entity-test",
			ConnectionID:   "connection:observe-entity-test",
			GrantID:        "grant:observe-entity-test",
			Scopes:         []string{"ledger.observe-entity:organisation"},
			TargetResource: "goal:one",
			PolicyVersion:  "garden.organisation.entity-observe.v1",
		},
		Decision: &scopedObservationTargetBinding{
			TargetLedger:   "decision",
			CredentialID:   "credential:observe-decision-test",
			ConnectionID:   "connection:observe-decision-test",
			GrantID:        "grant:observe-decision-test",
			Scopes:         []string{"ledger.observe-decision:decision"},
			TargetResource: "decision:exact-review",
			PolicyVersion:  "garden.decision.observe.v1",
			Purpose:        "exact-review-decision-observation",
		},
	}
	config := filepath.Join(dir, "scoped-binding.json")
	write := func(value interface{}) {
		data, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if writeErr := os.WriteFile(config, data, 0600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	write(scoped)
	issuerPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	challenges := auth.NewChallenges(func() time.Time { return now })
	policy := auth.AlgorithmPolicy{Version: "policy:participant", EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(time.Hour), ParticipantAlgorithms: []string{auth.ParticipantAlgorithmEd25519}}
	verifier := auth.Verifier{PublicKey: issuerPublic, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }, ParticipantChallenges: challenges, ParticipantPolicy: func(context.Context, auth.Principal, time.Time) (auth.AlgorithmPolicy, error) {
		return policy, nil
	}, ParticipantKey: func(context.Context, auth.Principal, time.Time) (auth.ParticipantKey, error) {
		return normalized, nil
	}}
	for _, testCase := range []struct {
		target     string
		credential string
		scope      string
	}{
		{"product", scoped.Product.CredentialID, "ledger.observe-product:product"},
		{"organisation", scoped.Organisation.CredentialID, "ledger.observe-entity:organisation"},
		{"decision", scoped.Decision.CredentialID, "ledger.observe-decision:decision"},
	} {
		challenge, challengeErr := challenges.Issue()
		if challengeErr != nil {
			t.Fatal(challengeErr)
		}
		token, proofErr := proof(key, config, challenge, now, testCase.target)
		if proofErr != nil {
			t.Fatalf("scoped %s proof rejected: %v", testCase.target, proofErr)
		}
		ctx, authErr := verifier.Authenticate(context.Background(), token, testCase.scope)
		if authErr != nil {
			t.Fatalf("scoped %s proof failed verification: %v", testCase.target, authErr)
		}
		p, ok := auth.FromContext(ctx)
		if !ok || p.CredentialID != testCase.credential || !reflect.DeepEqual(p.Scopes, []string{testCase.scope}) || p.ExpiresAt != now.Add(4*time.Minute).Unix() || p.Participant != scoped.Participant {
			t.Fatalf("scoped %s proof used the wrong credential or scope", testCase.target)
		}
		if _, deniedErr := verifier.Authenticate(context.Background(), token, map[string]string{"product": "ledger.observe-entity:organisation", "organisation": "ledger.observe-decision:decision", "decision": "ledger.observe-product:product"}[testCase.target]); deniedErr == nil {
			t.Fatalf("scoped %s proof satisfied another Ledger scope", testCase.target)
		}
	}
	challenge, err := challenges.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = proof(key, config, challenge, now); err == nil {
		t.Fatal("scoped binding minted a proof without a selected target")
	}
	widened := scoped
	widened.Product.Scopes = []string{"ledger.observe-product:product", "ledger.read:product"}
	write(widened)
	if _, err = proof(key, config, challenge, now, "product"); err == nil {
		t.Fatal("widened scoped credential scopes were accepted")
	}
	missingDecision := scoped
	missingDecision.Decision = nil
	write(missingDecision)
	if _, err = proof(key, config, challenge, now, "decision"); err == nil {
		t.Fatal("missing Decision target was accepted")
	}
	missingDecisionPurpose := scoped
	decisionTarget := *scoped.Decision
	decisionTarget.Purpose = ""
	missingDecisionPurpose.Decision = &decisionTarget
	write(missingDecisionPurpose)
	if _, err = proof(key, config, challenge, now, "decision"); err == nil {
		t.Fatal("Decision target without an independent purpose was accepted")
	}
	legacy := binding{CredentialID: "cred:legacy", Subject: "service:test", Participant: "software:test", Tenant: "garden.test", Issuer: "issuer", Audience: "garden", Scopes: []string{"ledger.read:product"}, EffectiveUntil: scoped.Expires, Algorithm: auth.ParticipantAlgorithmEd25519, Fingerprint: fingerprint}
	write(legacy)
	if _, err = proof(key, config, challenge, now, "product"); err == nil {
		t.Fatal("legacy binding was accepted as a scoped target")
	}
}
