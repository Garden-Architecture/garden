package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/auth"
	"garden.local/architecture/internal/store"
)

func TestArchitectureAuditRequiresOneAuthorityPosition(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	suffix := strings.Repeat("a", 24)
	attempt := "attempt-" + suffix
	id := "credential:owner-audit-" + suffix
	verifier := auth.Verifier{PublicKey: public, Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Now: func() time.Time { return now }}
	calls := 0
	advance := false
	probeAllowed := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ledgers/product/identity-audit" {
			if probeAllowed {
				http.Error(w, "method rejected", 400)
			} else {
				http.Error(w, "scope denied", 403)
			}
			return
		}
		if _, e := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "ledger.audit-identities:product"); e != nil {
			http.Error(w, "denied", 403)
			return
		}
		var req struct {
			Candidates []store.IdentityCandidate `json:"candidates"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "bad", 400)
			return
		}
		calls++
		var response auditResponse
		response.Authority.Tenant = "garden.architecture"
		response.Authority.Ledger = "product"
		response.Position = 3
		if advance && calls%2 == 0 {
			response.Position = 4
		}
		for _, candidate := range req.Candidates {
			response.Entries = append(response.Entries, store.IdentityAuditEntry{IdentityCandidate: candidate})
		}
		_ = json.NewEncoder(w).Encode(response)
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
	tokenName := "architecture-audit-token-" + suffix
	state := setupState{CredentialID: id, TokenFile: tokenName, Expires: now.Add(15 * time.Minute).Unix(), CertificateFingerprint: "pin", Steps: []setupStep{{Confirmed: true}}}
	if err = saveNamedSetup(dir, "architecture-audit-"+suffix+".json", state, true); err != nil {
		t.Fatal(err)
	}
	token, err := auth.SignEd25519(auth.Principal{CredentialID: id, Subject: "owner:local", Participant: "person:owner", Tenant: "garden.architecture", Issuer: "local-architecture-issuer", Audience: "garden-local-architecture", Scopes: []string{"ledger.audit-identities:product"}, IssuedAt: now.Unix(), ExpiresAt: state.Expires}, private)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, tokenName), []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	candidates := make([]store.IdentityCandidate, 513)
	for i := range candidates {
		candidates[i] = store.IdentityCandidate{Kind: "node", ID: fmt.Sprintf("node:%d", i)}
	}
	input, _ := json.Marshal(struct {
		Candidates []store.IdentityCandidate `json:"candidates"`
	}{candidates})
	result, err := auditArchitectureIdentities(context.Background(), dir, server.URL, cert, "pin", attempt, private, bytes.NewReader(input), now)
	if err != nil || len(result.Entries) != 513 || result.Position != 3 || len(result.ScopeProbes) != 4 {
		t.Fatalf("valid audit: %v", err)
	}
	calls = 0
	advance = true
	if _, err = auditArchitectureIdentities(context.Background(), dir, server.URL, cert, "pin", attempt, private, bytes.NewReader(input), now); err == nil {
		t.Fatal("position change accepted")
	}
	advance = false
	probeAllowed = true
	calls = 0
	if _, err = auditArchitectureIdentities(context.Background(), dir, server.URL, cert, "pin", attempt, private, bytes.NewReader(input), now); err == nil || calls != 0 {
		t.Fatal("audit continued after unexpected scope probe response")
	}
	probeAllowed = false
	candidates[1] = candidates[0]
	input, _ = json.Marshal(struct {
		Candidates []store.IdentityCandidate `json:"candidates"`
	}{candidates})
	calls = 0
	if _, err = auditArchitectureIdentities(context.Background(), dir, server.URL, cert, "pin", attempt, private, bytes.NewReader(input), now); err == nil || calls != 0 {
		t.Fatal("duplicate identities sent")
	}
}
