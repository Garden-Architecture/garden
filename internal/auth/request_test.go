package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLegacyRequestAuthenticatorDoesNotAcceptOtherSchemes(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	principal := Principal{Subject: "subject", Participant: "person:test", Tenant: "tenant", Issuer: "issuer", Audience: "audience", Scopes: []string{"ledger.read:product"}, IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := SignEd25519(principal, private)
	if err != nil {
		t.Fatal(err)
	}
	var verifier RequestAuthenticator = Verifier{PublicKey: public, Issuer: "issuer", Audience: "audience", Now: func() time.Time { return now }}
	request := httptest.NewRequest("GET", "https://example.test/v1/ledgers/product/node?id=fixture", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	ctx, err := verifier.AuthenticateRequest(request, "ledger.read:product")
	if err != nil {
		t.Fatal(err)
	}
	resolved, ok := FromContext(ctx)
	if !ok || resolved.Participant != principal.Participant {
		t.Fatal("verified participant not propagated")
	}
	request.Header.Set("Authorization", "DPoP "+token)
	if _, err = verifier.AuthenticateRequest(request, "ledger.read:product"); err == nil {
		t.Fatal("legacy verifier accepted DPoP scheme")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if _, err = verifier.AuthenticateRequest(request, "ledger.apply"); err == nil {
		t.Fatal("missing scope accepted")
	}
}
