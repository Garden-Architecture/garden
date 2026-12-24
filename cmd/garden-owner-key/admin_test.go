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
)

func TestOwnerAdminCallRequiresTrustedLocalTLS(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	verifier := auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := "people.grant"
		if r.URL.Path == "/v1/administration/approvals" {
			scope = "decision.approve"
		}
		ctx, err := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), scope)
		if err != nil {
			t.Error(err)
			http.Error(w, "forbidden", 403)
			return
		}
		principal, _ := auth.FromContext(ctx)
		if r.URL.Path == "/v1/administration/foundation" && (len(principal.Scopes) != 2 || principal.Scopes[1] != "garden.genesis") {
			t.Error("founder scope missing")
		}
		calls++
		_, _ = w.Write([]byte(`{"id":"op:test"}`))
	}))
	defer server.Close()
	cert := filepath.Join(t.TempDir(), "service.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	request := adminCallRequest{Service: server.URL, CertificateFile: cert, Endpoint: "/v1/administration/credentials", Tenant: "synthetic", Issuer: "issuer", Audience: "garden", Subject: "owner", Participant: "owner", Payload: json.RawMessage(`{"action":"revoke"}`)}
	data, _ := json.Marshal(request)
	result, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now)
	if err != nil || !strings.Contains(string(result), "op:test") || calls != 1 {
		t.Fatalf("result %s, error %v, calls %d", result, err, calls)
	}
	request.Endpoint = "/v1/administration/foundation"
	request.Payload = json.RawMessage(`{}`)
	data, _ = json.Marshal(request)
	if _, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now); err != nil || calls != 2 {
		t.Fatalf("foundation call: %v", err)
	}
	request.Endpoint = "/v1/administration/approvals"
	data, _ = json.Marshal(request)
	if _, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now); err != nil || calls != 3 {
		t.Fatalf("approval call: %v", err)
	}
	request.Service = "https://example.com:443"
	data, _ = json.Marshal(request)
	if _, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now); err == nil {
		t.Fatal("external service accepted")
	}
	request.Service = server.URL
	request.Endpoint = "/v1/ledgers/product/apply"
	data, _ = json.Marshal(request)
	if _, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now); err == nil {
		t.Fatal("unapproved endpoint accepted")
	}
}

func TestOwnerAdminCallBuildsExactAuthorityHistoryQuery(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	verifier := auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/administration/authority-history" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.URL.Query().Get("manager_grant") != "grant:manager" || r.URL.Query().Get("node_id") != "connection:development" || r.URL.Query().Get("link_id") != "link:connection:development" || len(r.URL.Query()) != 3 {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		if _, err := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); err != nil {
			t.Errorf("authority history scope rejected: %v", err)
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()
	cert := filepath.Join(t.TempDir(), "service.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	request := adminCallRequest{Service: server.URL, CertificateFile: cert, Endpoint: "/v1/administration/authority-history", Tenant: "garden", Issuer: "issuer", Audience: "garden", Subject: "owner", Participant: "person:owner", ManagerGrant: "grant:manager", NodeID: "connection:development", LinkID: "link:connection:development"}
	data, _ := json.Marshal(request)
	result, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now)
	if err != nil || strings.TrimSpace(string(result)) != "[]" {
		t.Fatalf("authority history call: %s %v", result, err)
	}
	request.LinkID = ""
	data, _ = json.Marshal(request)
	if _, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now); err == nil {
		t.Fatal("incomplete authority history request accepted")
	}
}

func TestOwnerAdminCallBuildsParticipantAuthorityHistoryQuery(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	verifier := auth.Verifier{PublicKey: public, Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/administration/authority-history" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.URL.Query().Get("manager_grant") != "grant:manager" || r.URL.Query().Get("node_id") != "software:reader" || len(r.URL.Query()) != 2 {
			t.Errorf("unexpected participant history query: %s", r.URL.RawQuery)
		}
		if _, err := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); err != nil {
			t.Errorf("authority history scope rejected: %v", err)
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()
	cert := filepath.Join(t.TempDir(), "service.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	request := adminCallRequest{Service: server.URL, CertificateFile: cert, Endpoint: "/v1/administration/authority-history", Tenant: "garden", Issuer: "issuer", Audience: "garden", Subject: "owner", Participant: "person:owner", ManagerGrant: "grant:manager", NodeID: "software:reader"}
	data, _ := json.Marshal(request)
	result, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now)
	if err != nil || strings.TrimSpace(string(result)) != "[]" {
		t.Fatalf("participant authority history call: %s %v", result, err)
	}
	request.LinkID = "link:connection:reader"
	data, _ = json.Marshal(request)
	if _, err := callAdmin(context.Background(), private, strings.NewReader(string(data)), now); err == nil {
		t.Fatal("participant history with connection link accepted")
	}
}
