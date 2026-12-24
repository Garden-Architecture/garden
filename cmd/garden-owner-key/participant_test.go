package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/domain"
)

func TestSyntheticParticipantEnrollmentIsScopedAndRetryable(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	current := now
	verifier := auth.Verifier{PublicKey: public, Issuer: "local-synthetic-issuer", Audience: "garden-local-synthetic", Now: func() time.Time { return current }}
	records := map[string]domain.Node{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, e := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.URL.Path == "/v1/administration/authority" {
			n, ok := records[r.URL.Query().Get("id")]
			if !ok {
				http.Error(w, "unavailable", 403)
				return
			}
			_ = json.NewEncoder(w).Encode(n)
			return
		}
		var req map[string]interface{}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		field, kind := "grant", "authority-grant"
		if r.URL.Path == "/v1/administration/credentials" {
			field, kind = "credential", "participant-credential"
		}
		v, ok := req[field].(map[string]interface{})
		if !ok {
			http.Error(w, "invalid", 400)
			return
		}
		id, _ := v["id"].(string)
		if req["action"] == "revoke" {
			n, exists := records[id]
			if !exists {
				http.Error(w, "unavailable", 403)
				return
			}
			n.Meta["status"] = "revoked"
			records[id] = n
			op := domain.Operation{ID: "op:revoke", Seq: int64(len(records) + 1), ActorID: "person:owner", PlanID: "plan:revoke", PlanHash: "sha256:revoke", Changes: []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": id, "meta": n.Meta}}}}
			_ = json.NewEncoder(w).Encode(op)
			return
		}
		if _, exists := records[id]; exists {
			http.Error(w, "duplicate", 403)
			return
		}
		meta := map[string]interface{}{"kind": kind, "status": "active", "target_ledger": "product"}
		for _, name := range []string{"subject", "permission", "participant", "issuer", "audience", "effective_from", "effective_until", "target_resource", "policy_version", "allowed_resources", "allowed_increments", "participant_public_key", "participant_key_algorithm", "participant_key_fingerprint"} {
			if value, ok := v[name]; ok {
				meta[name] = value
			}
		}
		if value, ok := v["scopes"]; ok {
			meta["allowed_scopes"] = value
		}
		records[id] = domain.Node{ID: id, Meta: meta}
		op := domain.Operation{ID: "op:test", Seq: int64(len(records)), ActorID: "person:owner", PlanID: "plan:test", PlanHash: "sha256:test", Changes: []domain.Change{{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": id, "meta": meta}}}}
		_ = json.NewEncoder(w).Encode(op)
	}))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), "owner")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = setupParticipant(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err == nil {
		t.Fatal("participant enrolled before Product effect")
	}
	intents := seedIntents()
	changes := make([]domain.Change, len(intents))
	for i, intent := range intents {
		changes[i] = domain.Change{Kind: intent.Kind, Payload: intent.Payload}
	}
	plan := &domain.Plan{ID: "plan:seed", ActorID: "person:owner", Intents: intents, Expanded: changes, Hash: "sha256:seed"}
	effect := domain.Operation{ID: "op:seed", Seq: 1, ActorID: "person:owner", PlanID: plan.ID, PlanHash: plan.Hash, Changes: changes, Authorization: &domain.AuthorizationEvidence{Reference: "decision:seed"}}
	evidence, _ := json.Marshal(effect)
	if err = saveSeed(dir, seedState{CertificateFingerprint: "fingerprint", DecisionID: "decision:seed", Plan: plan, EffectConfirmed: true, EffectEvidence: evidence}, true); err != nil {
		t.Fatal(err)
	}
	grant, err := setupParticipant(context.Background(), dir, server.URL, cert, "fingerprint", private, now)
	if err != nil {
		t.Fatal(err)
	}
	if grant == "" || len(records) != 2 {
		t.Fatal("participant facts missing")
	}
	again, err := setupParticipant(context.Background(), dir, server.URL, cert, "fingerprint", private, now)
	if err != nil || again != grant || len(records) != 2 {
		t.Fatalf("participant retry: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "synthetic-participant-token"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("participant token unavailable or unsafe")
	}
	prior, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-token"))
	if err != nil {
		t.Fatal(err)
	}
	current = now.Add(2 * time.Hour)
	renewed, err := renewExpiredParticipant(context.Background(), dir, server.URL, cert, "fingerprint", private, current)
	if err != nil || renewed == grant || len(records) != 4 {
		t.Fatalf("renewal failed: %v", err)
	}
	state, err := loadNamedSetup(dir, "synthetic-participant-setup.json")
	if err != nil || state.TokenFile == "" || state.TokenFile == "synthetic-participant-token" {
		t.Fatal("renewed token identity unavailable")
	}
	if _, err = os.Stat(filepath.Join(dir, state.TokenFile)); err != nil {
		t.Fatal(err)
	}
	retained, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-token"))
	if err != nil || string(retained) != string(prior) {
		t.Fatal("prior token was not retained")
	}
	againRenewed, err := renewExpiredParticipant(context.Background(), dir, server.URL, cert, "fingerprint", private, current)
	if err != nil || againRenewed != renewed || len(records) != 4 {
		t.Fatalf("renewal retry failed: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-setup.json"))
	if err != nil {
		t.Fatal(err)
	}
	recoveryID := "recovery-1a40d004836486ff24e19385"
	recovered, tokenName, err := recoveryParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", recoveryID, private, current)
	if err != nil || recovered == renewed || len(records) != 6 {
		t.Fatalf("recovered participant: %v", err)
	}
	againRecovered, againToken, err := recoveryParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", recoveryID, private, current)
	if err != nil || againRecovered != recovered || againToken != tokenName || len(records) != 6 {
		t.Fatal("recovery enrollment is not retryable")
	}
	after, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-setup.json"))
	if err != nil || string(after) != string(before) {
		t.Fatal("recovery enrollment changed source participant state")
	}
	if _, _, err = recoveryParticipant(context.Background(), dir, server.URL, cert, "fingerprint", "../unsafe", private, current); err == nil {
		t.Fatal("invalid recovery ID accepted")
	}
	if _, _, err = recoveryParticipant(context.Background(), dir, server.URL, cert, "fingerprint", recoveryID, private, current); err == nil {
		t.Fatal("source service identity accepted for recovery")
	}
	foundation := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/administration/foundation" {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	foundation.TLS = server.TLS.Clone()
	foundation.StartTLS()
	defer foundation.Close()
	retryID := "recovery-abcdef0123456789abcdef01"
	oldName := "synthetic-recovery-participant-abcdef0123456789abcdef01.json"
	oldState := setupState{Service: foundation.URL, CertificateFingerprint: "recovery-fingerprint", Steps: []setupStep{{Endpoint: "/v1/administration/grants", Attempted: true}, {Endpoint: "/v1/administration/credentials"}}}
	if err := saveNamedSetup(dir, oldName, oldState, true); err != nil {
		t.Fatal(err)
	}
	oldBytes, err := os.ReadFile(filepath.Join(dir, oldName))
	if err != nil {
		t.Fatal(err)
	}
	attempt := "attempt-111111111111111111111111"
	retried, retryToken, err := recoveryRetryAfterFoundation404(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, attempt, private, current)
	if err != nil || retried == "" || retryToken == "" {
		t.Fatalf("foundation retry: %v", err)
	}
	againRetry, _, err := recoveryRetryAfterFoundation404(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, attempt, private, current)
	if err != nil || againRetry != retried {
		t.Fatalf("foundation retry is not idempotent: %v", err)
	}
	retainedOld, err := os.ReadFile(filepath.Join(dir, oldName))
	if err != nil || string(retainedOld) != string(oldBytes) {
		t.Fatal("uncertain attempt not retained")
	}
	if err := verifyFoundationOnly(context.Background(), server.URL, cert); err == nil {
		t.Fatal("ordinary administration service accepted as foundation")
	}
	priorName := "synthetic-recovery-participant-abcdef0123456789abcdef01-attempt-111111111111111111111111.json"
	priorState, err := os.ReadFile(filepath.Join(dir, priorName))
	if err != nil {
		t.Fatal(err)
	}
	current = current.Add(2 * time.Hour)
	renewedRecovery, renewedRecoveryToken, err := renewRecoveredAttempt(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, attempt, private, current)
	if err != nil || renewedRecovery == retried || renewedRecoveryToken == retryToken {
		t.Fatalf("recovery renewal: %v", err)
	}
	againRecovery, againToken, err := renewRecoveredAttempt(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, attempt, private, current)
	if err != nil || againRecovery != renewedRecovery || againToken != renewedRecoveryToken {
		t.Fatal("recovery renewal not idempotent")
	}
	retainedPrior, err := os.ReadFile(filepath.Join(dir, priorName))
	if err != nil || string(retainedPrior) != string(priorState) {
		t.Fatal("recovery renewal altered prior attempt")
	}
	if _, _, err := renewRecoveredAttempt(context.Background(), dir, server.URL, cert, "wrong-fingerprint", retryID, attempt, private, current); err == nil {
		t.Fatal("wrong recovery identity accepted")
	}
	participantPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicEncoded := base64.StdEncoding.EncodeToString(participantPublic)
	keyGrant, bindingName, err := setupRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, publicEncoded, 7, private, current)
	if err != nil || keyGrant == "" || bindingName == "" {
		t.Fatalf("recovery key enrollment: %v", err)
	}
	againKeyGrant, againBinding, err := setupRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, publicEncoded, 7, private, current)
	if err != nil || againKeyGrant != keyGrant || againBinding != bindingName {
		t.Fatal("key enrollment not idempotent")
	}
	otherPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := setupRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, base64.StdEncoding.EncodeToString(otherPublic), 7, private, current); err == nil {
		t.Fatal("replaced participant key accepted")
	}
	if _, _, err := setupRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, publicEncoded, 31, private, current); err == nil {
		t.Fatal("unbounded enrollment accepted")
	}
	afterKey, err := os.ReadFile(filepath.Join(dir, "synthetic-participant-setup.json"))
	if err != nil || string(afterKey) != string(before) {
		t.Fatal("key enrollment altered source participant state")
	}
	if err := revokeRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, private, current); err != nil {
		t.Fatalf("key revoke: %v", err)
	}
	if err := revokeRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, private, current); err != nil {
		t.Fatalf("key revoke retry: %v", err)
	}
	if _, _, err := setupRecoveryKeyParticipant(context.Background(), dir, server.URL, cert, "recovery-fingerprint", retryID, publicEncoded, 7, private, current); err == nil {
		t.Fatal("revoked key enrollment silently restored")
	}
}
