package integration

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// This synthetic issuer uses the standard library directly, independently of
// the service's JOSE verifier. No real credentials or authorities are used.
func identityMLDSAProviderAndToken(t *testing.T, now time.Time) (string, string) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"ML-DSA-65"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "kid": "synthetic-key", "use": "sig", "pub": base64.RawURLEncoding.EncodeToString(key.Public().(*mldsa.PublicKey).Bytes())}}})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	issuer = server.URL
	header, _ := json.Marshal(map[string]any{"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "synthetic-key"})
	claims, _ := json.Marshal(map[string]any{"iss": issuer, "aud": "garden-api", "sub": "external-subject", "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(), "scope": "ledger.plan ledger.apply people.grant", "participant": "person:attacker", "tenant": "attacker"})
	body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	signature, err := key.Sign(nil, []byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, body + "." + base64.RawURLEncoding.EncodeToString(signature)
}
