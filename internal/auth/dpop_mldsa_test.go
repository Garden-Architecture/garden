package auth

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPolicyDPoPMLDSA65AndReplay(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	public := base64.RawURLEncoding.EncodeToString(key.Public().(*mldsa.PublicKey).Bytes())
	jwk := map[string]string{"alg": "ML-DSA-65", "kty": "AKP", "pub": public}
	canonical, _ := json.Marshal(jwk)
	thumb := sha256.Sum256(canonical)
	jkt := base64.RawURLEncoding.EncodeToString(thumb[:])
	now := time.Now().UTC().Truncate(time.Second)
	token := "synthetic-access-token"
	hash := sha256.Sum256([]byte(token))
	header, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ML-DSA-65", "jwk": jwk})
	claims, _ := json.Marshal(map[string]any{"jti": "synthetic-proof", "htm": "GET", "htu": "https://garden.example/target", "iat": now.Unix(), "ath": base64.RawURLEncoding.EncodeToString(hash[:])})
	payload := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	signature, err := key.Sign(nil, []byte(payload), nil)
	if err != nil {
		t.Fatal(err)
	}
	proof := payload + "." + base64.RawURLEncoding.EncodeToString(signature)
	r := httptest.NewRequest("GET", "https://garden.example/target", nil)
	r.Header.Set("DPoP", proof)
	v, err := newDPoPProofVerifier(NewMemoryDPoPReplayStore(), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := AlgorithmPolicy{Version: "policy:test", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Minute), ProofAlgorithms: []string{"ML-DSA-65"}}
	alg, err := v.VerifyPolicy(context.Background(), r, token, jkt, now, p)
	if err != nil || alg != "ML-DSA-65" {
		t.Fatalf("valid proof: %q %v", alg, err)
	}
	if _, err = v.VerifyPolicy(context.Background(), r, token, jkt, now, p); err == nil {
		t.Fatal("replayed proof accepted")
	}
	for _, tc := range []struct {
		name  string
		token string
		jkt   string
		at    time.Time
	}{
		{"wrong token", "other-token", jkt, now},
		{"wrong bound key", token, base64.RawURLEncoding.EncodeToString(make([]byte, 32)), now},
		{"expired proof", token, jkt, now.Add(2 * time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh, err := newDPoPProofVerifier(NewMemoryDPoPReplayStore(), nil)
			if err != nil {
				t.Fatal(err)
			}
			active := p
			active.EffectiveUntil = now.Add(5 * time.Minute)
			if _, err := fresh.VerifyPolicy(context.Background(), r, tc.token, tc.jkt, tc.at, active); err == nil {
				t.Fatal("invalid proof accepted")
			}
		})
	}
	p.ProofAlgorithms = []string{"ES256"}
	if _, err = v.VerifyPolicy(context.Background(), r, token, jkt, now, p); err == nil {
		t.Fatal("proof outside policy accepted")
	}
	if err = v.Verify(context.Background(), r, token, jkt, now); err == nil {
		t.Fatal("legacy verifier silently accepted ML-DSA proof")
	}
}
