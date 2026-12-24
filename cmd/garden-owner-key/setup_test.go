package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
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

func TestOwnerSetupReconcilesLostResponse(t *testing.T) {
	for _, profile := range []string{"synthetic", "architecture", "named"} {
		t.Run(profile, func(t *testing.T) { testOwnerSetupReconciliation(t, profile) })
	}
}
func testOwnerSetupReconciliation(t *testing.T, profile string) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	issuer, audience, ownerDir := "local-synthetic-issuer", "garden-local-synthetic", "owner"
	if profile == "architecture" {
		issuer, audience, ownerDir = "local-architecture-issuer", "garden-local-architecture", ".garden-owner-architecture"
	}
	if profile == "named" {
		issuer, audience, ownerDir = "local-garden-candidate-issuer", "garden-local-candidate", ".garden-owner-named-candidate"
	}
	verifier := auth.Verifier{PublicKey: public, Issuer: issuer, Audience: audience, Now: func() time.Time { return now }}
	records := map[string]domain.Node{}
	loseFirst := true
	failRead := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, e := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.URL.Path == "/v1/administration/authority" {
			if failRead {
				http.Error(w, "unavailable", http.StatusForbidden)
				return
			}
			n, ok := records[r.URL.Query().Get("id")]
			if !ok {
				http.Error(w, "unavailable", 403)
				return
			}
			_ = json.NewEncoder(w).Encode(n)
			return
		}
		var request map[string]interface{}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		field, kind := "grant", "authority-grant"
		if r.URL.Path == "/v1/administration/credentials" {
			field, kind = "credential", "participant-credential"
		}
		v, ok := request[field].(map[string]interface{})
		if !ok {
			http.Error(w, "invalid", 400)
			return
		}
		id, _ := v["id"].(string)
		if request["action"] == "revoke" {
			node, exists := records[id]
			if !exists {
				http.Error(w, "unavailable", 403)
				return
			}
			node.Meta["status"] = "revoked"
			records[id] = node
			operation := domain.Operation{ID: "op:revoke", Seq: int64(len(records) + 1), ActorID: "person:owner", PlanID: "plan:revoke", PlanHash: "sha256:revoke", Changes: []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": id, "meta": node.Meta}}}}
			_ = json.NewEncoder(w).Encode(operation)
			return
		}
		if _, exists := records[id]; exists {
			http.Error(w, "conflict", 403)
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
		if loseFirst {
			loseFirst = false
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
			return
		}
		operation := domain.Operation{ID: "op:test", Seq: int64(len(records)), ActorID: "person:owner", PlanID: "plan:test", PlanHash: "sha256:test", Changes: []domain.Change{{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": id, "meta": meta}}}}
		_ = json.NewEncoder(w).Encode(operation)
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	dir := filepath.Join(t.TempDir(), ownerDir)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "service.crt")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := setupOwner(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost response not reported: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one committed fact, got %d", len(records))
	}
	failRead = true
	if err := setupOwner(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("unavailable authority not kept uncertain: %v", err)
	}
	if len(records) != 1 {
		t.Fatal("uncertain outcome was retried")
	}
	failRead = false
	if err := setupOwner(context.Background(), dir, server.URL, cert, "fingerprint", private, now); err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("unexpected authority count: %d", len(records))
	}
	restarted := httptest.NewUnstartedServer(handler)
	restarted.TLS = &tls.Config{Certificates: server.TLS.Certificates, MinVersion: tls.VersionTLS13}
	restarted.StartTLS()
	defer restarted.Close()
	if err := setupOwner(context.Background(), dir, restarted.URL, cert, "fingerprint", private, now); err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if len(records) != 3 {
		t.Fatal("retry duplicated authority")
	}
	state, err := loadSetup(dir)
	if err != nil || state.Steps[0].EvidenceKind != "authority-read" || state.Steps[1].EvidenceKind != "operation-receipt" {
		t.Fatalf("reconciliation evidence missing: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "synthetic-owner-token"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("owner token unavailable or unsafe")
	}
	if profile == "architecture" || profile == "named" {
		participant, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		encoded := base64.StdEncoding.EncodeToString(participant)
		scopes := []string{"ledger.plan", "ledger.apply", "ledger.read:product"}
		jobs := []string{"GA-J01.1", "GA-J03.2"}
		grant, binding, err := setupScopedKeyParticipant(context.Background(), dir, server.URL, cert, "fingerprint", encoded, 7, private, now, "actual-participant.json", "actual-binding.json", scopes, "software:development-participant", "product:garden-architecture", jobs, []string{"F0", "F1"})
		if err != nil {
			t.Fatalf("architecture participant: %v", err)
		}
		again, same, err := setupScopedKeyParticipant(context.Background(), dir, server.URL, cert, "fingerprint", encoded, 7, private, now, "actual-participant.json", "actual-binding.json", scopes, "software:development-participant", "product:garden-architecture", jobs, []string{"F0", "F1"})
		if err != nil || grant != again || same != binding {
			t.Fatal("participant retry duplicated authority")
		}
		if _, _, err = setupScopedKeyParticipant(context.Background(), dir, server.URL, cert, "fingerprint", encoded, 7, private, now, "actual-participant.json", "actual-binding.json", scopes, "software:development-participant", "product:garden-architecture", []string{"GA-J02.1"}, []string{"F0", "F1"}); err == nil {
			t.Fatal("scope escalation accepted on retry")
		}
		if err := revokeNamedParticipant(context.Background(), dir, server.URL, cert, "fingerprint", "actual-participant.json", "actual-revocation.json", private, now); err != nil {
			t.Fatalf("architecture participant revocation: %v", err)
		}
		if err := revokeNamedParticipant(context.Background(), dir, server.URL, cert, "fingerprint", "actual-participant.json", "actual-revocation.json", private, now); err != nil {
			t.Fatalf("reconciled revocation: %v", err)
		}
		participantState, err := loadNamedSetup(dir, "actual-participant.json")
		if err != nil || records[participantState.CredentialID].Meta["status"] != "revoked" || records[grant].Meta["status"] != "revoked" {
			t.Fatal("architecture participant records not revoked")
		}
	}
}
