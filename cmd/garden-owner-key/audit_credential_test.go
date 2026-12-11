package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

func TestArchitectureAuditCredentialReconcilesAndIsNarrow(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	verifier := auth.Verifier{PublicKey: public, Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Now: func() time.Time { return now }}
	var record domain.Node
	writes := 0
	lost := true
	lostRevocation := true
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); err != nil {
			http.Error(w, "denied", 403)
			return
		}
		if r.URL.Path == "/v1/administration/authority" {
			if record.ID == "" {
				http.Error(w, "missing", 403)
				return
			}
			_ = json.NewEncoder(w).Encode(record)
			return
		}
		if r.URL.Path != "/v1/administration/credentials" {
			http.Error(w, "wrong endpoint", 403)
			return
		}
		var req struct {
			Action     string                 `json:"action"`
			Credential map[string]interface{} `json:"credential"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		c := req.Credential
		if req.Action == "revoke" {
			if c["id"] != record.ID {
				http.Error(w, "wrong credential", 403)
				return
			}
			record.Meta["status"] = "revoked"
			writes++
			if lostRevocation {
				lostRevocation = false
				conn, _, _ := w.(http.Hijacker).Hijack()
				conn.Close()
				return
			}
			_ = json.NewEncoder(w).Encode(domain.Operation{ID: "op:revoke", Seq: 2, ActorID: "person:owner", PlanID: "plan:revoke", PlanHash: "sha256:revoke", Changes: []domain.Change{{Kind: domain.ChangeAmendNode, Payload: map[string]interface{}{"node_id": record.ID, "meta": record.Meta}}}})
			return
		}
		meta := map[string]interface{}{"kind": "participant-credential", "status": "active", "target_ledger": "product"}
		for _, field := range []string{"subject", "participant", "issuer", "audience", "effective_from", "effective_until"} {
			meta[field] = c[field]
		}
		meta["allowed_scopes"] = c["scopes"]
		record = domain.Node{ID: c["id"].(string), Meta: meta}
		writes++
		if lost {
			lost = false
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(domain.Operation{ID: "op:test", Seq: 1, ActorID: "person:owner", PlanID: "plan:test", PlanHash: "sha256:test", Changes: []domain.Change{{Kind: domain.ChangeCreateNode, Payload: map[string]interface{}{"node_id": record.ID, "meta": meta}}}})
	}))
	defer server.Close()
	dir := filepath.Join(t.TempDir(), ".garden-owner-architecture")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "service.crt")
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	attempt := "attempt-" + strings.Repeat("a", 24)
	if _, err = prepareArchitectureAuditCredential(context.Background(), dir, server.URL, cert, "pin", attempt, private, now); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost response: %v", err)
	}
	name, err := prepareArchitectureAuditCredential(context.Background(), dir, server.URL, cert, "pin", attempt, private, now)
	if err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Fatal("credential duplicated")
	}
	from, e1 := time.Parse(time.RFC3339Nano, record.Meta["effective_from"].(string))
	until, e2 := time.Parse(time.RFC3339Nano, record.Meta["effective_until"].(string))
	if e1 != nil || e2 != nil || until.Sub(from) != 15*time.Minute || until.After(now.Add(15*time.Minute)) {
		t.Fatal("audit credential authority interval exceeds 15 minutes")
	}
	token, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = verifier.Authenticate(context.Background(), strings.TrimSpace(string(token)), "ledger.audit-identities:product"); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"ledger.read:product", "ledger.plan", "ledger.apply", "ledger.stage-material:product"} {
		if _, err = verifier.Authenticate(context.Background(), strings.TrimSpace(string(token)), scope); err == nil {
			t.Fatalf("unexpected scope %s", scope)
		}
	}
	if _, err = prepareArchitectureAuditCredential(context.Background(), dir, server.URL, cert, "pin", attempt, private, now.Add(16*time.Minute)); err == nil {
		t.Fatal("expired attempt accepted")
	}
	// A lost issuance response can remain unconfirmed until after expiry. The
	// revoker must reconcile its recorded attempt without issuing it again.
	issueName := "architecture-audit-" + strings.Repeat("a", 24) + ".json"
	state, err := loadNamedSetup(dir, issueName)
	if err != nil {
		t.Fatal(err)
	}
	state.Steps[0].Confirmed = false
	state.Steps[0].Attempted = false
	if err = saveNamedSetup(dir, issueName, state, false); err != nil {
		t.Fatal(err)
	}
	if err = revokeArchitectureAuditCredential(context.Background(), dir, server.URL, cert, "pin", attempt, private, now); err == nil || writes != 1 {
		t.Fatal("unattempted issue must never be dispatched by revocation")
	}
	state.Steps[0].Attempted = true
	if err = saveNamedSetup(dir, issueName, state, false); err != nil {
		t.Fatal(err)
	}
	now = now.Add(16 * time.Minute)
	if err = revokeArchitectureAuditCredential(context.Background(), dir, server.URL, cert, "pin", attempt, private, now); err == nil || !strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost revocation: %v", err)
	}
	if err = revokeArchitectureAuditCredential(context.Background(), dir, server.URL, cert, "pin", attempt, private, now); err != nil {
		t.Fatal(err)
	}
	if writes != 2 || record.Meta["status"] != "revoked" {
		t.Fatal("revocation duplicated or missing")
	}
}
