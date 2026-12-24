package auth

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The issuer composes its own JWT and AKP representation and signs directly
// with the standard library, independently of the verifier's JOSE package.
func TestPolicyOIDCMLDSA65Issuer(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	var issuer string
	var mu sync.RWMutex
	current := key
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"ML-DSA-65"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		defer mu.RUnlock()
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "kid": "key-1", "use": "sig", "pub": base64.RawURLEncoding.EncodeToString(current.Public().(*mldsa.PublicKey).Bytes())}}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	issuer = server.URL
	resolver := func(_ context.Context, iss, sub string, at time.Time) (ExternalIdentity, error) {
		if iss != issuer || sub != "software:synthetic" {
			return ExternalIdentity{}, errors.New("unknown")
		}
		return ExternalIdentity{BindingID: "binding:synthetic", Participant: "software:synthetic", Tenant: "garden", AllowedScopes: []string{"read"}, EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(time.Hour)}, nil
	}
	policy := AlgorithmPolicy{Version: "synthetic:v1", EffectiveFrom: now.Add(-time.Hour), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"ML-DSA-65"}}
	policyUnavailable := false
	authenticator, err := NewPolicyOIDCAccessTokenAuthenticator(context.Background(), issuer, "garden-api", resolver, func(context.Context, string, time.Time) (AlgorithmPolicy, error) {
		if policyUnavailable {
			return AlgorithmPolicy{}, errors.New("synthetic policy unavailable")
		}
		return policy, nil
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	sign := func(k *mldsa.PrivateKey) string {
		t.Helper()
		header, _ := json.Marshal(map[string]any{"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "key-1"})
		claims, _ := json.Marshal(map[string]any{"iss": issuer, "aud": "garden-api", "sub": "software:synthetic", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "scope": "read"})
		payload := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
		sig, err := k.Sign(nil, []byte(payload), nil)
		if err != nil {
			t.Fatal(err)
		}
		return payload + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	check := func(token string) error {
		r := httptest.NewRequest("GET", "http://garden.example/", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		_, err := authenticator.AuthenticateRequest(r, "read")
		return err
	}
	token := sign(key)
	if err := check(token); err != nil {
		t.Fatalf("valid ML-DSA token: %v", err)
	}
	policy.TokenAlgorithms = []string{"ES256"}
	if err := check(token); err == nil {
		t.Fatal("accepted algorithm outside current policy")
	}
	policy.TokenAlgorithms = []string{"ML-DSA-65"}
	policy.Revoked = true
	if err := check(token); err == nil {
		t.Fatal("accepted revoked policy")
	}
	policy.Revoked = false
	policyUnavailable = true
	if err := check(token); !errors.Is(err, ErrAuthenticationUnavailable) {
		t.Fatalf("unavailable policy: %v", err)
	}
	policyUnavailable = false
	policy.EffectiveUntil = now
	if err := check(token); err == nil {
		t.Fatal("accepted expired policy")
	}
	policy.EffectiveUntil = now.Add(time.Hour)
	rotated, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	rotatedToken := sign(rotated)
	if err := check(rotatedToken); err == nil {
		t.Fatal("accepted an unpublished key")
	}
	mu.Lock()
	current = rotated
	mu.Unlock()
	if err := check(rotatedToken); err != nil {
		t.Fatalf("rotated key was not refreshed: %v", err)
	}
	parts := strings.Split(token, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"other"}`))
	if err := check(strings.Join(parts, ".")); err == nil {
		t.Fatal("accepted modified payload")
	}
}
