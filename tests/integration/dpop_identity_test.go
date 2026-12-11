package integration

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/api"
	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/gardengate"
	"garden.local/architecture/internal/governance"
	"garden.local/architecture/internal/kernel"
	"garden.local/architecture/internal/planner"
	"garden.local/architecture/internal/policy"
	"garden.local/architecture/internal/store"
	"github.com/go-jose/go-jose/v4"
)

func TestDPoPIdentityReachesGateAndFailsClosedAfterRevocation(t *testing.T) {
	_, peopleDSN := database(t)
	_, decisionsDSN := database(t)
	_, targetDSN := database(t)
	open := func(dsn string) *store.PostgresStore {
		t.Helper()
		result, err := store.NewPostgresStore(dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { result.Close() })
		return result
	}
	people, decisions, targetLedger := open(peopleDSN), open(decisionsDSN), open(targetDSN)
	replayLedger := open(targetDSN)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tenant, ledgerID := "tenant.dpop", "target"
	owner, verified := seedIdentityOwner(t, people, tenant, ledgerID, now)
	seedIdentityParticipant(t, people, verified, owner.Participant, tenant, "person:garden")
	manager := seedManagerGrant(t, people, verified, owner.Participant, tenant, ledgerID, now)

	issuer, providerKey := identityOIDCProvider(t)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt := integrationDPoPThumbprint(t, &clientKey.PublicKey)
	binding := governance.IdentityBinding{ID: "binding:dpop-live", Issuer: issuer, Subject: "external-dpop", Participant: "person:garden", AllowedScopes: []string{"ledger.plan", "ledger.apply", "ledger.read:target"}, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(10 * time.Minute)}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, ledgerID, "issue", binding, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	nonceKey := make([]byte, 32)
	if _, err = rand.Read(nonceKey); err != nil {
		t.Fatal(err)
	}
	nonces, err := auth.NewHMACDPoPNonceSource(nonceKey, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewDPoPAccessTokenAuthenticator(context.Background(), issuer, "garden-api", func(ctx context.Context, tokenIssuer, subject string, at time.Time) (auth.ExternalIdentity, error) {
		return governance.ResolveIdentityBinding(ctx, people, tenant, tokenIssuer, subject, ledgerID, at)
	}, store.NewDPoPReplayStore(replayLedger), nonces, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	token := integrationDPoPToken(t, providerKey, issuer, now, jkt, "ledger.plan ledger.apply people.grant")

	sources := gardengate.LedgerSources{People: people, Decisions: decisions, TargetLedger: ledgerID, Now: func() time.Time { return now }}
	gate := gardengate.PrincipalGate{Tenant: tenant, Gate: gardengate.Gate{Approvals: sources, Authority: sources, Now: func() time.Time { return now }}, CheckCredential: func(ctx context.Context, p auth.Principal, at time.Time) error {
		return governance.CheckCredential(ctx, people, p, ledgerID, at)
	}}
	svc := kernel.NewService(targetLedger, planner.NewPlanner(targetLedger, planner.NewExpander(), planner.NewHasher()), policy.NewEngine(), gate.Authorize)
	server := httptest.NewServer(api.Server{Verifier: authenticator, Ledgers: map[string]api.Ledger{ledgerID: {Service: svc, Store: targetLedger, Tenant: tenant}}})
	defer server.Close()

	nonce := ""
	proofSequence := 0
	post := func(path string, body interface{}) *http.Response {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		proofSequence++
		target := server.URL + path
		proof := integrationDPoPProof(t, clientKey, http.MethodPost, target, token, nonce, now, fmt.Sprintf("integration-proof-%d", proofSequence))
		request, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "DPoP "+token)
		request.Header.Set("DPoP", proof)
		request.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}

	challenge := post("/v1/ledgers/target/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:premature", "title": "Premature"}}}})
	challenge.Body.Close()
	nonce = challenge.Header.Get("DPoP-Nonce")
	if challenge.StatusCode != http.StatusUnauthorized || nonce == "" || challenge.Header.Get("WWW-Authenticate") != `DPoP error="use_dpop_nonce"` {
		t.Fatalf("DPoP nonce challenge missing: %d %q %q", challenge.StatusCode, nonce, challenge.Header.Get("WWW-Authenticate"))
	}
	// The real PostgreSQL replay-store result must remain a definite denial,
	// not be confused with unavailable replay protection.
	replayURL := server.URL + "/v1/ledgers/target/plan"
	reusedProof := integrationDPoPProof(t, clientKey, http.MethodPost, replayURL, token, nonce, now, "integration-proof-replayed")
	for i := 0; i < 2; i++ {
		req, e := http.NewRequest(http.MethodPost, replayURL, strings.NewReader(`{}`))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", reusedProof)
		response, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		response.Body.Close()
		if i == 1 && response.StatusCode != http.StatusForbidden {
			t.Fatalf("replayed proof status: %d", response.StatusCode)
		}
	}

	planResponse := post("/v1/ledgers/target/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:dpop", "title": "DPoP change"}}}})
	var plan domain.Plan
	if planResponse.StatusCode != http.StatusOK || json.NewDecoder(planResponse.Body).Decode(&plan) != nil || plan.ID == "" {
		data, _ := io.ReadAll(planResponse.Body)
		planResponse.Body.Close()
		t.Fatalf("DPoP plan failed: %d %s", planResponse.StatusCode, data)
	}
	planResponse.Body.Close()
	before, err := targetLedger.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil {
		t.Fatal(err)
	}
	denied := post("/v1/ledgers/target/apply", map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "missing"})
	denied.Body.Close()
	if denied.StatusCode == http.StatusOK {
		t.Fatal("DPoP authentication manufactured Garden authority")
	}
	after, err := targetLedger.ResolveAsOf(context.Background(), domain.AsOf{})
	if err != nil || after != before {
		t.Fatalf("denied DPoP effect changed history: %d %v", after, err)
	}

	execute := governance.Grant{ID: "grant:dpop-execute", Subject: binding.Participant, Permission: "execute", TargetLedger: ledgerID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	approve := governance.Grant{ID: "grant:dpop-approve", Subject: owner.Participant, Permission: "approve", TargetLedger: ledgerID, EffectiveFrom: now.Add(-time.Minute), EffectiveUntil: now.Add(5 * time.Minute)}
	for _, grant := range []governance.Grant{execute, approve} {
		if _, err = governance.CreateGrant(verified, people, tenant, grant, func() time.Time { return now }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:dpop", plan.ID, plan.Hash, binding.Participant, execute.ID, now.Add(2*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	applied := post("/v1/ledgers/target/apply", map[string]string{"plan_id": plan.ID, "plan_hash": plan.Hash, "approval_id": "approval:dpop"})
	var operation domain.Operation
	if applied.StatusCode != http.StatusOK || json.NewDecoder(applied.Body).Decode(&operation) != nil {
		data, _ := io.ReadAll(applied.Body)
		applied.Body.Close()
		t.Fatalf("approved DPoP effect failed: %d %s", applied.StatusCode, data)
	}
	applied.Body.Close()
	if operation.ActorID != binding.Participant || operation.Authorization == nil || operation.Authorization.CredentialID != binding.ID {
		t.Fatalf("DPoP provenance missing: %+v", operation)
	}

	stalePlanResponse := post("/v1/ledgers/target/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:dpop-stale", "title": "Stale DPoP change"}}}})
	var stalePlan domain.Plan
	if stalePlanResponse.StatusCode != http.StatusOK || json.NewDecoder(stalePlanResponse.Body).Decode(&stalePlan) != nil {
		stalePlanResponse.Body.Close()
		t.Fatalf("stale DPoP plan failed: %d", stalePlanResponse.StatusCode)
	}
	stalePlanResponse.Body.Close()
	if _, err = governance.Approve(verified, people, decisions, tenant, approve.ID, ledgerID, "approval:dpop-stale", stalePlan.ID, stalePlan.Hash, binding.Participant, execute.ID, now.Add(2*time.Minute), func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	proofSequence++
	staleRequest := httptest.NewRequest(http.MethodPost, server.URL+"/v1/ledgers/target/apply", nil)
	staleRequest.Header.Set("Authorization", "DPoP "+token)
	staleRequest.Header.Set("DPoP", integrationDPoPProof(t, clientKey, http.MethodPost, server.URL+"/v1/ledgers/target/apply", token, nonce, now, "integration-proof-stale"))
	staleContext, err := authenticator.AuthenticateRequest(staleRequest, "ledger.apply")
	if err != nil {
		t.Fatal(err)
	}
	if err = replayLedger.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable := post("/v1/ledgers/target/plan", map[string]interface{}{"intents": []domain.Intent{{Kind: domain.IntentCreateNode, Payload: map[string]interface{}{"node_id": "node:replay-outage", "title": "Unavailable"}}}})
	unavailable.Body.Close()
	if unavailable.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("replay store outage status: %d", unavailable.StatusCode)
	}
	if _, err = governance.ManageIdentityBinding(verified, people, tenant, manager, ledgerID, "revoke", binding, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	historyBefore, _ := targetLedger.ResolveAsOf(context.Background(), domain.AsOf{})
	if _, err = svc.Apply(staleContext, kernel.ApplyRequest{ActorID: binding.Participant, PlanID: stalePlan.ID, PlanHash: stalePlan.Hash, ResolutionID: "approval:dpop-stale"}); err == nil {
		t.Fatal("previously authenticated revoked DPoP binding applied")
	}
	historyAfter, _ := targetLedger.ResolveAsOf(context.Background(), domain.AsOf{})
	if historyAfter != historyBefore {
		t.Fatalf("revoked DPoP effect changed history: %d -> %d", historyBefore, historyAfter)
	}
}

func integrationDPoPProof(t *testing.T, key *ecdsa.PrivateKey, method, target, token, nonce string, now time.Time, jti string) string {
	t.Helper()
	jwk := jose.JSONWebKey{Key: &key.PublicKey, Algorithm: string(jose.ES256), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader(jose.HeaderKey("jwk"), jwk))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(token))
	claims := map[string]interface{}{"jti": jti, "htm": method, "htu": target, "iat": now.Unix()}
	if token != "" {
		claims["ath"] = base64.RawURLEncoding.EncodeToString(digest[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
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

func integrationDPoPToken(t *testing.T, key *rsa.PrivateKey, issuer string, now time.Time, jkt, scope string) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "at+jwt", "kid": "identity-test-key"})
	claims, _ := json.Marshal(map[string]interface{}{"iss": issuer, "aud": "garden-api", "sub": "external-dpop", "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(), "scope": scope, "participant": "person:attacker", "tenant": "attacker", "cnf": map[string]string{"jkt": jkt}})
	body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(body))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func integrationDPoPThumbprint(t *testing.T, key interface{}) string {
	t.Helper()
	jwk := jose.JSONWebKey{Key: key}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(thumbprint)
}
