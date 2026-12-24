package integration

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/store"
)

func TestMLDSADPoPReplayAcrossVerifierInstances(t *testing.T) {
	_, pd := database(t)
	_, td := database(t)
	open := func(dsn string) *store.PostgresStore {
		s, e := store.NewPostgresStore(dsn)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	people, target1, target2 := open(pd), open(td), open(td)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	tenant, ledger := "tenant.mldsa-dpop", "target"
	owner, ownerCtx := seedIdentityOwner(t, people, tenant, ledger, now)
	seedIdentityParticipant(t, people, ownerCtx, owner.Participant, tenant, "person:garden")
	manager := seedManagerGrant(t, people, ownerCtx, owner.Participant, tenant, ledger, now)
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
		k["kid"] = "synthetic"
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{k}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	issuer = srv.URL
	binding := governance.IdentityBinding{ID: "binding:mldsa-dpop", Issuer: issuer, Subject: "external-subject", Participant: "person:garden", AllowedScopes: []string{"ledger.read:" + ledger}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, e = governance.ManageIdentityBinding(ownerCtx, people, tenant, manager, ledger, "issue", binding, clock); e != nil {
		t.Fatal(e)
	}
	policy := auth.AlgorithmPolicy{Version: "policy:mldsa-dpop", EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(time.Hour), TokenAlgorithms: []string{"ML-DSA-65"}, ProofAlgorithms: []string{"ML-DSA-65"}}
	if _, e = governance.ManageAuthenticationPolicy(ownerCtx, people, tenant, manager, ledger, "issue", policy.Version, issuer, policy, clock); e != nil {
		t.Fatal(e)
	}
	canonical, _ := json.Marshal(jwk(proofKey))
	thumb := sha256.Sum256(canonical)
	jkt := base64.RawURLEncoding.EncodeToString(thumb[:])
	sign := func(k *mldsa.PrivateKey, h, c any) string {
		t.Helper()
		hh, _ := json.Marshal(h)
		cc, _ := json.Marshal(c)
		body := base64.RawURLEncoding.EncodeToString(hh) + "." + base64.RawURLEncoding.EncodeToString(cc)
		sig, e := k.Sign(nil, []byte(body), nil)
		if e != nil {
			t.Fatal(e)
		}
		return body + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	token := sign(issuerKey, map[string]any{"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "synthetic"}, map[string]any{"iss": issuer, "aud": "garden-api", "sub": binding.Subject, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "scope": "ledger.read:" + ledger, "cnf": map[string]string{"jkt": jkt}})
	digest := sha256.Sum256([]byte(token))
	proof := sign(proofKey, map[string]any{"alg": "ML-DSA-65", "typ": "dpop+jwt", "jwk": jwk(proofKey)}, map[string]any{"jti": "shared-proof", "htm": "GET", "htu": "https://garden.example/resource", "iat": now.Unix(), "ath": base64.RawURLEncoding.EncodeToString(digest[:])})
	create := func(target *store.PostgresStore) *auth.OIDCAccessTokenAuthenticator {
		t.Helper()
		a, e := auth.NewPolicyDPoPAccessTokenAuthenticator(context.Background(), issuer, "garden-api", func(c context.Context, iss, sub string, at time.Time) (auth.ExternalIdentity, error) {
			return governance.ResolveIdentityBinding(c, people, tenant, iss, sub, ledger, at)
		}, func(c context.Context, iss string, at time.Time) (auth.AlgorithmPolicy, error) {
			return governance.ResolveAuthenticationPolicy(c, people, tenant, ledger, iss, policy.Version, at)
		}, store.NewDPoPReplayStore(target), nil, clock)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	a, b := create(target1), create(target2)
	request := func() *http.Request {
		r := httptest.NewRequest("GET", "https://garden.example/resource", nil)
		r.Header.Set("Authorization", "DPoP "+token)
		r.Header.Set("DPoP", proof)
		return r
	}
	results := make(chan error, 2)
	var start sync.WaitGroup
	start.Add(1)
	for _, v := range []*auth.OIDCAccessTokenAuthenticator{a, b} {
		go func(v *auth.OIDCAccessTokenAuthenticator) {
			start.Wait()
			_, err := v.AuthenticateRequest(request(), "ledger.read:"+ledger)
			results <- err
		}(v)
	}
	start.Done()
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("exactly one shared proof must succeed: %v / %v", first, second)
	}
	restarted := create(target2)
	if _, e = restarted.AuthenticateRequest(request(), "ledger.read:"+ledger); e == nil {
		t.Fatal("replay survived verifier restart")
	}
}
