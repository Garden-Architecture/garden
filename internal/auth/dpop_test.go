package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestDPoPTokenEndpointProofBindsKeyAndRejectsReplay(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryDPoPReplayStore()
	request := httptest.NewRequest(http.MethodPost, "https://issuer.example/token", nil)
	request.Header.Set("DPoP", signTestDPoPProof(t, key, dpopProofOptions{Method: http.MethodPost, URI: "https://issuer.example/token", JTI: "token-request-1", IssuedAt: now}))
	jkt, err := VerifyDPoPTokenRequest(context.Background(), request, store, now)
	if err != nil || jkt != testDPoPThumbprint(t, &key.PublicKey) {
		t.Fatalf("proof failed: %v", err)
	}
	if _, err := VerifyDPoPTokenRequest(context.Background(), request, store, now); err == nil {
		t.Fatal("replayed proof accepted")
	}
	request.Header.Set("DPoP", signTestDPoPProof(t, key, dpopProofOptions{Method: http.MethodGet, URI: "https://issuer.example/token", JTI: "token-request-2", IssuedAt: now}))
	if _, err := VerifyDPoPTokenRequest(context.Background(), request, store, now); err == nil {
		t.Fatal("wrong method accepted")
	}
}

func TestDPoPAccessTokenBindsProofToRequestKeyAndToken(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	issuer, providerKey := oidcTestProvider(t)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt := testDPoPThumbprint(t, &clientKey.PublicKey)
	authenticator := newTestDPoPAuthenticator(t, issuer, now, NewMemoryDPoPReplayStore(), nil)
	token := dpopBoundToken(t, providerKey, issuer, now, jkt, "ledger.read:product ledger.apply")
	target := "https://garden.example/v1/ledgers/product/node?id=fixture"
	makeRequest := func(proof string) *http.Request {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.Header.Set("Authorization", "DPoP "+token)
		request.Header.Set("DPoP", proof)
		return request
	}
	validProof := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-valid-0001", IssuedAt: now})
	ctx, err := authenticator.AuthenticateRequest(makeRequest(validProof), "ledger.read:product")
	if err != nil {
		t.Fatal(err)
	}
	principal, ok := FromContext(ctx)
	if !ok || principal.Participant != "person:garden" || principal.CredentialID != "binding:external-1" {
		t.Fatalf("DPoP principal missing: %+v", principal)
	}

	assertDenied := func(name string, request *http.Request) {
		t.Helper()
		if _, err := authenticator.AuthenticateRequest(request, "ledger.read:product"); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	assertDenied("replayed proof", makeRequest(validProof))

	methodProof := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodPost, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-method-0002", IssuedAt: now})
	assertDenied("method mismatch", makeRequest(methodProof))

	uriProof := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/other", AccessToken: token, JTI: "proof-uri-0003", IssuedAt: now})
	assertDenied("URI mismatch", makeRequest(uriProof))

	hashProof := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-hash-0004", IssuedAt: now, ATH: "not-the-token-hash"})
	assertDenied("access-token hash mismatch", makeRequest(hashProof))

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyProof := signTestDPoPProof(t, otherKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-key-0005", IssuedAt: now})
	assertDenied("key mismatch", makeRequest(keyProof))

	staleProof := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-stale-0006", IssuedAt: now.Add(-2 * time.Minute)})
	assertDenied("stale proof", makeRequest(staleProof))

	futureProof := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-future-0007", IssuedAt: now.Add(time.Minute)})
	assertDenied("future proof", makeRequest(futureProof))

	wrongType := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-type-0008", IssuedAt: now, Type: "JWT"})
	assertDenied("proof type", makeRequest(wrongType))

	privateHeader := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-private-0009", IssuedAt: now, PrivateJWK: true})
	assertDenied("private JWK header", makeRequest(privateHeader))

	request := makeRequest(validProof)
	request.Header.Set("Authorization", "Bearer "+token)
	assertDenied("Bearer downgrade", request)
}

func TestDPoPRequiresBoundTokenAndServerNonce(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	issuer, providerKey := oidcTestProvider(t)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	nonces, err := NewHMACDPoPNonceSource(key, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	authenticator := newTestDPoPAuthenticator(t, issuer, now, NewMemoryDPoPReplayStore(), nonces)
	jkt := testDPoPThumbprint(t, &clientKey.PublicKey)
	token := dpopBoundToken(t, providerKey, issuer, now, jkt, "ledger.read:product")
	requestWith := func(authorization, proof string) *http.Request {
		request := httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/node", nil)
		request.Header.Set("Authorization", authorization)
		if proof != "" {
			request.Header.Set("DPoP", proof)
		}
		return request
	}

	withoutNonce := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-nonce-0001", IssuedAt: now})
	_, err = authenticator.AuthenticateRequest(requestWith("DPoP "+token, withoutNonce), "ledger.read:product")
	var challenge *DPoPNonceRequiredError
	if !errors.As(err, &challenge) || challenge.Nonce == "" {
		t.Fatalf("missing nonce challenge: %v", err)
	}
	withNonce := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-nonce-0002", IssuedAt: now, Nonce: challenge.Nonce})
	if _, err = authenticator.AuthenticateRequest(requestWith("DPoP "+token, withNonce), "ledger.read:product"); err != nil {
		t.Fatalf("fresh nonce rejected: %v", err)
	}

	badNonce := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: token, JTI: "proof-nonce-0003", IssuedAt: now, Nonce: "tampered"})
	_, err = authenticator.AuthenticateRequest(requestWith("DPoP "+token, badNonce), "ledger.read:product")
	if !errors.As(err, &challenge) || challenge.Nonce == "" {
		t.Fatalf("bad nonce did not produce a fresh challenge: %v", err)
	}

	unbound := testClaims(issuer, "garden-api", "external-1", now)
	unbound["scope"] = "ledger.read:product"
	unboundToken := signTestJWT(t, providerKey, "at+jwt", unbound)
	unboundProof := signTestDPoPProof(t, clientKey, dpopProofOptions{Method: http.MethodGet, URI: "https://garden.example/v1/ledgers/product/node", AccessToken: unboundToken, JTI: "proof-nonce-0004", IssuedAt: now, Nonce: challenge.Nonce})
	if _, err = authenticator.AuthenticateRequest(requestWith("DPoP "+unboundToken, unboundProof), "ledger.read:product"); err == nil {
		t.Fatal("unbound token accepted by DPoP verifier")
	}
}

func TestDPoPNonceSourceRejectsExpiredAndTamperedChallenges(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	source, err := NewHMACDPoPNonceSource(key, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := source.IssueDPoPNonce(context.Background(), now)
	if err != nil || nonce == "" {
		t.Fatalf("nonce issue: %v", err)
	}
	if err = source.ValidateDPoPNonce(context.Background(), nonce, now.Add(30*time.Second)); err != nil {
		t.Fatalf("fresh nonce rejected: %v", err)
	}
	if err = source.ValidateDPoPNonce(context.Background(), nonce, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired nonce accepted")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(nonce)
	raw[0] ^= 1
	if err = source.ValidateDPoPNonce(context.Background(), base64.RawURLEncoding.EncodeToString(raw), now); err == nil {
		t.Fatal("tampered nonce accepted")
	}
}

func TestDPoPRejectsBoundTokenAtBearerVerifier(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	issuer, providerKey := oidcTestProvider(t)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bearer := newTestOIDCAuthenticator(t, issuer, now, []string{"ledger.read:product"})
	token := dpopBoundToken(t, providerKey, issuer, now, testDPoPThumbprint(t, &clientKey.PublicKey), "ledger.read:product")
	request := httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/node", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	if _, err = bearer.AuthenticateRequest(request, "ledger.read:product"); err == nil {
		t.Fatal("bound token accepted as bearer")
	}

	otherConfirmation := testClaims(issuer, "garden-api", "external-1", now)
	otherConfirmation["scope"] = "ledger.read:product"
	otherConfirmation["cnf"] = map[string]interface{}{"x5t#S256": "certificate-bound"}
	otherToken := signTestJWT(t, providerKey, "at+jwt", otherConfirmation)
	request = httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/node", nil)
	request.Header.Set("Authorization", "Bearer "+otherToken)
	if _, err = bearer.AuthenticateRequest(request, "ledger.read:product"); err == nil {
		t.Fatal("non-DPoP confirmation-bound token accepted as bearer")
	}
}

type dpopProofOptions struct {
	Method      string
	URI         string
	AccessToken string
	JTI         string
	IssuedAt    time.Time
	Type        string
	Nonce       string
	ATH         string
	PrivateJWK  bool
}

func signTestDPoPProof(t *testing.T, key *ecdsa.PrivateKey, options dpopProofOptions) string {
	t.Helper()
	typ := options.Type
	if typ == "" {
		typ = "dpop+jwt"
	}
	var headerKey interface{} = &key.PublicKey
	if options.PrivateJWK {
		headerKey = key
	}
	jwk := jose.JSONWebKey{Key: headerKey, Algorithm: string(jose.ES256), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader(jose.HeaderKey("jwk"), jwk))
	if err != nil {
		t.Fatal(err)
	}
	ath := options.ATH
	if ath == "" {
		digest := sha256.Sum256([]byte(options.AccessToken))
		ath = base64.RawURLEncoding.EncodeToString(digest[:])
	}
	claims := map[string]interface{}{"jti": options.JTI, "htm": options.Method, "htu": options.URI, "iat": options.IssuedAt.Unix(), "ath": ath}
	if options.Nonce != "" {
		claims["nonce"] = options.Nonce
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func dpopBoundToken(t *testing.T, providerKey *rsa.PrivateKey, issuer string, now time.Time, jkt, scopes string) string {
	t.Helper()
	claims := testClaims(issuer, "garden-api", "external-1", now)
	claims["scope"] = scopes
	claims["cnf"] = map[string]interface{}{"jkt": jkt}
	return signTestJWT(t, providerKey, "at+jwt", claims)
}

func testDPoPThumbprint(t *testing.T, key interface{}) string {
	t.Helper()
	jwk := jose.JSONWebKey{Key: key}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(thumbprint)
}

func newTestDPoPAuthenticator(t *testing.T, issuer string, now time.Time, replay DPoPReplayStore, nonces DPoPNonceSource) *OIDCAccessTokenAuthenticator {
	t.Helper()
	resolver := func(_ context.Context, gotIssuer, subject string, at time.Time) (ExternalIdentity, error) {
		if gotIssuer != issuer || subject != "external-1" || at.IsZero() {
			return ExternalIdentity{}, errors.New("binding unavailable")
		}
		return ExternalIdentity{
			BindingID:      "binding:external-1",
			Participant:    "person:garden",
			Tenant:         "garden",
			AllowedScopes:  []string{"ledger.read:product", "ledger.apply"},
			EffectiveFrom:  now.Add(-time.Hour),
			EffectiveUntil: now.Add(time.Hour),
		}, nil
	}
	authenticator, err := NewDPoPAccessTokenAuthenticator(context.Background(), issuer, "garden-api", resolver, replay, nonces, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return authenticator
}

func TestDPoPProofRejectsMalformedJWK(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	issuer, providerKey := oidcTestProvider(t)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt := testDPoPThumbprint(t, &clientKey.PublicKey)
	token := dpopBoundToken(t, providerKey, issuer, now, jkt, "ledger.read:product")
	authenticator := newTestDPoPAuthenticator(t, issuer, now, NewMemoryDPoPReplayStore(), nil)
	jwk := jose.JSONWebKey{Key: &clientKey.PublicKey, Algorithm: "ES256"}
	raw, _ := json.Marshal(jwk)
	header := `{"alg":"none","typ":"dpop+jwt","jwk":` + string(raw) + `}`
	payload := `{"jti":"proof-none-0001","htm":"GET","htu":"https://garden.example/v1/ledgers/product/node","iat":` + strings.TrimSpace(jsonNumber(now.Unix())) + `,"ath":"` + testTokenHash(token) + `"}`
	proof := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + "."
	request := httptest.NewRequest(http.MethodGet, "https://garden.example/v1/ledgers/product/node", nil)
	request.Header.Set("Authorization", "DPoP "+token)
	request.Header.Set("DPoP", proof)
	if _, err = authenticator.AuthenticateRequest(request, "ledger.read:product"); err == nil {
		t.Fatal("unsecured DPoP proof accepted")
	}
}

func testTokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func jsonNumber(value int64) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}
