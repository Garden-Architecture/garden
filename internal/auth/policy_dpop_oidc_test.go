package auth

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPolicyOIDCWithIndependentMLDSADPoP(t *testing.T) {
	issuerKey, e := mldsa.GenerateKey(mldsa.MLDSA65())
	if e != nil {
		t.Fatal(e)
	}
	proofKey, e := mldsa.GenerateKey(mldsa.MLDSA65())
	if e != nil {
		t.Fatal(e)
	}
	jwk := func(k *mldsa.PrivateKey) map[string]string {
		return map[string]string{"alg": "ML-DSA-65", "kty": "AKP", "pub": base64.RawURLEncoding.EncodeToString(k.Public().(*mldsa.PublicKey).Bytes())}
	}
	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"ML-DSA-65"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		k := jwk(issuerKey)
		k["kid"] = "issuer-key"
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{k}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	issuer = server.URL
	now := time.Now().UTC().Truncate(time.Second)
	canonical, _ := json.Marshal(jwk(proofKey))
	thumb := sha256.Sum256(canonical)
	jkt := base64.RawURLEncoding.EncodeToString(thumb[:])
	sign := func(k *mldsa.PrivateKey, h, c any) string {
		t.Helper()
		header, _ := json.Marshal(h)
		claims, _ := json.Marshal(c)
		body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
		sig, e := k.Sign(nil, []byte(body), nil)
		if e != nil {
			t.Fatal(e)
		}
		return body + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	token := sign(issuerKey, map[string]any{"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "issuer-key"}, map[string]any{"iss": issuer, "aud": "garden-api", "sub": "synthetic", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "scope": "read", "cnf": map[string]string{"jkt": jkt}})
	digest := sha256.Sum256([]byte(token))
	proof := sign(proofKey, map[string]any{"alg": "ML-DSA-65", "typ": "dpop+jwt", "jwk": jwk(proofKey)}, map[string]any{"jti": "proof-one", "htm": "GET", "htu": "https://garden.example/resource", "iat": now.Unix(), "ath": base64.RawURLEncoding.EncodeToString(digest[:])})
	resolver := func(_ context.Context, iss, sub string, _ time.Time) (ExternalIdentity, error) {
		return ExternalIdentity{BindingID: "binding:synthetic", Participant: "software:synthetic", Tenant: "tenant", AllowedScopes: []string{"read"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour)}, nil
	}
	p := AlgorithmPolicy{Version: "policy:test", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"ML-DSA-65"}, ProofAlgorithms: []string{"ML-DSA-65"}}
	a, e := NewPolicyDPoPAccessTokenAuthenticator(context.Background(), issuer, "garden-api", resolver, func(context.Context, string, time.Time) (AlgorithmPolicy, error) { return p, nil }, NewMemoryDPoPReplayStore(), nil, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "https://garden.example/resource", nil)
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", proof)
	ctx, e := a.AuthenticateRequest(r, "read")
	if e != nil {
		t.Fatal(e)
	}
	principal, ok := FromContext(ctx)
	if !ok || principal.AuthProofAlgorithm != "ML-DSA-65" {
		t.Fatal("verified proof algorithm missing")
	}
	if _, e = a.AuthenticateRequest(r, "read"); e == nil {
		t.Fatal("replayed proof accepted")
	}
}
