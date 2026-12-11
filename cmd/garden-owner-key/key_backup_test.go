package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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
	"garden.local/architecture/internal/domain"
)

func TestOwnerKeyBackupRestoresIntoSeparateNonOverwritingDirectory(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "owner")
	if _, err := createKey(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := createRecoveryKey(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(home, "synthetic-owner-backup.json")
	password := "synthetic owner backup passphrase"
	before, err := ownerMaterial(dir)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := createOwnerBackup(dir, backup, password, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = createOwnerBackup(dir, backup, password, time.Now()); err == nil {
		t.Fatal("backup overwritten")
	}
	content, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(content), before.IssuerKey) || strings.Contains(string(content), "PRIVATE KEY") {
		t.Fatal("plaintext key in backup")
	}
	if _, _, err = openOwnerBackup(backup, "wrong synthetic passphrase"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	target := filepath.Join(home, ".garden-owner-recovery-test-0123456789abcdef01234567")
	if _, err = recoverOwnerBackup(home, backup, target, "wrong synthetic passphrase"); err == nil {
		t.Fatal("wrong passphrase restored keys")
	}
	if _, err = os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("wrong passphrase created target")
	}
	restored, err := recoverOwnerBackup(home, backup, target, password)
	if err != nil || restored != identity {
		t.Fatalf("key recovery: %v", err)
	}
	after, err := ownerMaterial(target)
	if err != nil || after != before {
		t.Fatal("restored keys differ")
	}
	restoredKey, err := readKey(target)
	if err != nil {
		t.Fatal(err)
	}
	originalKey, err := readKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	principal := auth.Principal{Subject: "owner:synthetic", Participant: "person:owner", Tenant: "garden.synthetic", Issuer: "issuer", Audience: "garden", Scopes: []string{"people.grant"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	token, err := auth.SignEd25519(principal, restoredKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.Verifier{PublicKey: originalKey.Public().(ed25519.PublicKey), Issuer: "issuer", Audience: "garden", Now: func() time.Time { return now }}
	if _, err = verifier.Authenticate(context.Background(), token, "people.grant"); err != nil {
		t.Fatal("recovered issuer could not authenticate")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/administration/authority" {
			http.NotFound(w, r)
			return
		}
		if _, e := verifier.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "people.grant"); e != nil {
			http.Error(w, "denied", 403)
			return
		}
		_ = json.NewEncoder(w).Encode(domain.Node{ID: "grant:owner-manager", Meta: map[string]interface{}{"kind": "authority-grant", "subject": "person:owner", "permission": "manage", "target_ledger": "product", "status": "active"}})
	}))
	defer server.Close()
	certPath := filepath.Join(home, "fixture-service.crt")
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	certDigest := sha256.Sum256(server.Certificate().Raw)
	// testRestoredOwnerAuthority uses the operational issuer/audience contract.
	verifier.Issuer, verifier.Audience = "local-synthetic-issuer", "garden-local-synthetic"
	if err = testRestoredOwnerAuthority(context.Background(), home, target, server.URL, certPath, fmt.Sprintf("%x", certDigest), now); err != nil {
		t.Fatal(err)
	}
	if err = testRestoredOwnerAuthority(context.Background(), home, target, server.URL, certPath, fmt.Sprintf("%064x", 0), now); err == nil {
		t.Fatal("untrusted recovered authority endpoint accepted")
	}
	rehearsalArchive := filepath.Join(home, "synthetic-owner-rehearsal.json")
	rehearsalTarget := filepath.Join(home, ".garden-owner-recovery-test-bbbbbbbbbbbbbbbbbbbbbbbb")
	rehearsed, err := rehearseOwnerBackup(context.Background(), home, dir, rehearsalArchive, rehearsalTarget, server.URL, certPath, fmt.Sprintf("%x", certDigest), password, now)
	if err != nil || rehearsed != identity {
		t.Fatalf("complete backup rehearsal failed: %v", err)
	}
	if _, err = rehearseOwnerBackup(context.Background(), home, dir, rehearsalArchive, rehearsalTarget, server.URL, certPath, fmt.Sprintf("%x", certDigest), password, now); err == nil {
		t.Fatal("backup rehearsal overwrote prior state")
	}
	if _, err = recoverOwnerBackup(home, backup, target, password); err == nil {
		t.Fatal("recovery target overwritten")
	}
	original, err := ownerMaterial(dir)
	if err != nil || original != before {
		t.Fatal("original keys changed")
	}
	if _, err = recoverOwnerBackup(home, backup, filepath.Join(home, "owner"), password); err == nil {
		t.Fatal("operational owner target accepted")
	}
	architectureBackup := filepath.Join(home, "architecture-owner-backup.json")
	architectureTarget := filepath.Join(home, ".garden-owner-architecture-recovery-test-cccccccccccccccccccccccc")
	architectureIdentity, err := createOwnerBackupForProfile(dir, architectureBackup, password, now, "architecture-local")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = recoverOwnerBackup(home, architectureBackup, filepath.Join(home, ".garden-owner-recovery-test-dddddddddddddddddddddddd"), password); err == nil {
		t.Fatal("architecture archive accepted as synthetic")
	}
	got, err := recoverOwnerBackupForProfile(home, architectureBackup, architectureTarget, password, "architecture-local")
	if err != nil || got != architectureIdentity {
		t.Fatalf("architecture restore failed: %v", err)
	}
	if _, err = recoverOwnerBackupForProfile(home, architectureBackup, architectureTarget, password, "architecture-local"); err == nil {
		t.Fatal("architecture recovery overwritten")
	}
	verifier.Issuer, verifier.Audience = "local-architecture-issuer", "garden-local-architecture"
	if err = testRestoredOwnerAuthorityForProfile(context.Background(), home, architectureTarget, server.URL, certPath, fmt.Sprintf("%x", certDigest), "architecture-local", now); err != nil {
		t.Fatalf("recovered architecture authority: %v", err)
	}
}

func TestTerminalPassphraseHelper(t *testing.T) {
	if os.Getenv("GARDEN_TEST_OWNER_PROMPT") != "1" {
		t.Skip("interactive prompt fixture not requested")
	}
	value, err := promptBackupPassphrase(true)
	if err != nil {
		t.Fatal(err)
	}
	if value != "synthetic-only-passphrase" {
		t.Fatal("terminal prompt returned unexpected value")
	}
	fmt.Println("synthetic prompt verified")
}
