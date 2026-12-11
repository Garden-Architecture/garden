package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type testOIDCRoundTripper func(*http.Request) (*http.Response, error)

func (f testOIDCRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOIDCTransportRejectsInsecureDiscoveredKeyEndpoint(t *testing.T) {
	called := false
	transport := oidcTransport{base: testOIDCRoundTripper(func(*http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusOK}, nil
	})}
	request := httptest.NewRequest(http.MethodGet, "http://attacker.example/keys", nil)
	if _, err := transport.RoundTrip(request); err == nil || called {
		t.Fatal("insecure discovered JWKS endpoint was accepted")
	}
	request = httptest.NewRequest(http.MethodGet, "http://127.0.0.1/keys", nil)
	if _, err := transport.RoundTrip(request); err != nil || !called {
		t.Fatal("synthetic loopback issuer was rejected")
	}
}

func TestOIDCAccessTokenBindsVerifiedSubjectAndScopes(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	issuer, key := oidcTestProvider(t)
	authenticator := newTestOIDCAuthenticator(t, issuer, now, []string{"ledger.read:product", "ledger.apply"})

	claims := testClaims(issuer, "garden-api", "external-1", now)
	claims["scope"] = "ledger.read:product ledger.apply admin"
	claims["participant"] = "person:attacker"
	claims["tenant"] = "attacker-tenant"
	token := signTestJWT(t, key, "at+jwt", claims)
	request := httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/node", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	ctx, err := authenticator.AuthenticateRequest(request, "ledger.read:product")
	if err != nil {
		t.Fatal(err)
	}
	principal, ok := FromContext(ctx)
	if !ok {
		t.Fatal("verified principal missing")
	}
	if principal.Participant != "person:garden" || principal.Tenant != "garden" || principal.CredentialID != "binding:external-1" || principal.Subject != "external-1" || principal.Issuer != issuer || principal.Audience != "garden-api" {
		t.Fatalf("unexpected principal: %+v", principal)
	}
	if len(principal.Scopes) != 2 || principal.Scopes[0] != "ledger.apply" || principal.Scopes[1] != "ledger.read:product" {
		t.Fatalf("token scopes were not intersected with the binding: %v", principal.Scopes)
	}

	arrayClaims := testClaims(issuer, "garden-api", "external-1", now)
	arrayClaims["scp"] = []string{"ledger.apply"}
	request.Header.Set("Authorization", "Bearer "+signTestJWT(t, key, "at+jwt", arrayClaims))
	if _, err = authenticator.AuthenticateRequest(request, "ledger.apply"); err != nil {
		t.Fatalf("array scope claim: %v", err)
	}
}

func TestOIDCAccessTokenRejectsUnverifiedOrOverbroadCredentials(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	issuer, key := oidcTestProvider(t)
	authenticator := newTestOIDCAuthenticator(t, issuer, now, []string{"ledger.read:product", "ledger.apply"})
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	assertDenied := func(name, token, scope string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/node", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		if _, err := authenticator.AuthenticateRequest(request, scope); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}

	valid := testClaims(issuer, "garden-api", "external-1", now)
	valid["scope"] = "ledger.read:product ledger.apply"
	validToken := signTestJWT(t, key, "at+jwt", valid)
	assertDenied("missing requested scope", validToken, "ledger.stage-material:product")

	wrongIssuer := cloneClaims(valid)
	wrongIssuer["iss"] = "https://wrong.example"
	assertDenied("issuer", signTestJWT(t, key, "at+jwt", wrongIssuer), "ledger.read:product")

	wrongAudience := cloneClaims(valid)
	wrongAudience["aud"] = "other-api"
	assertDenied("audience", signTestJWT(t, key, "at+jwt", wrongAudience), "ledger.read:product")

	expired := cloneClaims(valid)
	expired["iat"] = now.Add(-10 * time.Minute).Unix()
	expired["exp"] = now.Add(-time.Minute).Unix()
	assertDenied("expiry", signTestJWT(t, key, "at+jwt", expired), "ledger.read:product")
	future := cloneClaims(valid)
	future["nbf"] = now.Add(time.Minute).Unix()
	assertDenied("not before", signTestJWT(t, key, "at+jwt", future), "ledger.read:product")
	reversedLifetime := cloneClaims(valid)
	reversedLifetime["iat"] = now.Add(20 * time.Second).Unix()
	reversedLifetime["exp"] = now.Add(10 * time.Second).Unix()
	assertDenied("reversed lifetime", signTestJWT(t, key, "at+jwt", reversedLifetime), "ledger.read:product")

	assertDenied("signature", signTestJWT(t, otherKey, "at+jwt", valid), "ledger.read:product")
	assertDenied("ID token type", signTestJWT(t, key, "JWT", valid), "ledger.read:product")
	assertDenied("missing issue time", signTestJWT(t, key, "at+jwt", withoutClaim(valid, "iat")), "ledger.read:product")
	assertDenied("unmapped identity", signTestJWT(t, key, "at+jwt", withSubject(valid, "external-unknown")), "ledger.read:product")
	assertDenied("binding outside token lifetime", signTestJWT(t, key, "at+jwt", withExpiry(valid, now.Add(2*time.Hour))), "ledger.read:product")

	// The provider may issue a valid token with a scope that the Garden binding
	// does not permit; authority is still denied.
	bindingAuthenticator := newTestOIDCAuthenticator(t, issuer, now, []string{"ledger.read:product"})
	request := httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/plan", nil)
	request.Header.Set("Authorization", "Bearer "+validToken)
	if _, err = bindingAuthenticator.AuthenticateRequest(request, "ledger.apply"); err == nil {
		t.Fatal("binding scope not enforced")
	}

	request.Header.Set("Authorization", "DPoP "+validToken)
	if _, err = authenticator.AuthenticateRequest(request, "ledger.read:product"); err == nil {
		t.Fatal("DPoP accepted by bearer access-token verifier")
	}
}

func newTestOIDCAuthenticator(t *testing.T, issuer string, now time.Time, allowed []string) *OIDCAccessTokenAuthenticator {
	t.Helper()
	resolver := func(_ context.Context, gotIssuer, subject string, at time.Time) (ExternalIdentity, error) {
		if gotIssuer != issuer || subject != "external-1" || at.IsZero() {
			return ExternalIdentity{}, errors.New("binding unavailable")
		}
		return ExternalIdentity{
			BindingID:      "binding:external-1",
			Participant:    "person:garden",
			Tenant:         "garden",
			AllowedScopes:  allowed,
			EffectiveFrom:  now.Add(-time.Hour),
			EffectiveUntil: now.Add(time.Hour),
		}, nil
	}
	authenticator, err := NewOIDCAccessTokenAuthenticator(context.Background(), issuer, "garden-api", resolver, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return authenticator
}

func oidcTestProvider(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"issuer":                                issuer,
			"authorization_endpoint":                issuer + "/authorize",
			"token_endpoint":                        issuer + "/token",
			"jwks_uri":                              issuer + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": []map[string]string{{
			"kty": "RSA",
			"kid": "test-key",
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}})
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(mux)
	server.Listener = listener
	server.Start()
	issuer = "http://" + listener.Addr().String()
	t.Cleanup(server.Close)
	return issuer, key
}

func testClaims(issuer, audience, subject string, now time.Time) map[string]interface{} {
	return map[string]interface{}{
		"iss": issuer,
		"aud": audience,
		"sub": subject,
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
}

func signTestJWT(t *testing.T, key *rsa.PrivateKey, typ string, claims map[string]interface{}) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": typ, "kid": "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	hash := sha256.Sum256([]byte(body))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func cloneClaims(claims map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{}, len(claims))
	for key, value := range claims {
		result[key] = value
	}
	return result
}

func withoutClaim(claims map[string]interface{}, name string) map[string]interface{} {
	result := cloneClaims(claims)
	delete(result, name)
	return result
}

func withSubject(claims map[string]interface{}, subject string) map[string]interface{} {
	result := cloneClaims(claims)
	result["sub"] = subject
	return result
}

func withExpiry(claims map[string]interface{}, expiry time.Time) map[string]interface{} {
	result := cloneClaims(claims)
	result["exp"] = expiry.Unix()
	return result
}

func TestOIDCBindingDenialAndAuthorityOutageRemainDistinct(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	issuer, key := oidcTestProvider(t)
	claims := testClaims(issuer, "garden-api", "external-1", now)
	claims["scope"] = "ledger.read:product"
	token := signTestJWT(t, key, "at+jwt", claims)
	for _, tc := range []struct {
		name        string
		cause, want error
	}{
		{"denied", ErrIdentityBindingDenied, ErrIdentityBindingDenied},
		{"People unavailable", errors.New("storage unavailable"), ErrAuthenticationUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, err := NewOIDCAccessTokenAuthenticator(context.Background(), issuer, "garden-api", func(context.Context, string, string, time.Time) (ExternalIdentity, error) {
				return ExternalIdentity{}, tc.cause
			}, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/node", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			if _, err = verifier.AuthenticateRequest(req, "ledger.read:product"); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
