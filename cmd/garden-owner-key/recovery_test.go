package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"garden.local/architecture/internal/backup"
)

func TestRecoveryKeyIsSeparateAndNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	fingerprint, err := createRecoveryKey(dir, time.Now())
	if err != nil || len(fingerprint) != 64 {
		t.Fatalf("recovery key: %v", err)
	}
	keyPath := filepath.Join(dir, "recovery", "recovery.key")
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("recovery key permissions")
	}
	encoded, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		t.Fatal("missing key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := key.(*rsa.PrivateKey); !ok {
		t.Fatal("wrong recovery key type")
	}
	if _, err = createRecoveryKey(dir, time.Now()); err == nil {
		t.Fatal("existing recovery key overwritten")
	}
}

func TestSystemCMSEncryptionAndSignedManifest(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("system LibreSSL integration is macOS-specific")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := createRecoveryKey(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "recovery", "recovery.crt")
	keyPath := filepath.Join(dir, "recovery", "recovery.key")
	var ciphertext bytes.Buffer
	recipient, err := backup.EncryptCMS(context.Background(), bytes.NewBufferString("synthetic encrypted fixture"), certPath, fingerprint, &ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	data := ciphertext.Bytes()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := backup.Sign(bytes.NewReader(data), recipient, signer, private, time.Now(), []backup.LedgerHead{{Ledger: "people", Position: 1}, {Ledger: "product", Position: 1}, {Ledger: "decision", Position: 0}})
	if err != nil {
		t.Fatal(err)
	}
	signerHash := sha256.Sum256(signer.Raw)
	signerFingerprint := hex.EncodeToString(signerHash[:])
	if err = backup.Verify(bytes.NewReader(data), signed, recipient, signer, signerFingerprint); err != nil {
		t.Fatal(err)
	}
	var restored bytes.Buffer
	if err = backup.DecryptVerified(context.Background(), bytes.NewReader(data), signed, certPath, fingerprint, keyPath, signer, signerFingerprint, dir, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.String() != "synthetic encrypted fixture" {
		t.Fatal("restored plaintext mismatch")
	}
	cipherPath := filepath.Join(dir, "backup.cms")
	manifestPath := filepath.Join(dir, "backup.json")
	signerPath := filepath.Join(dir, "service.crt")
	manifestData, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	for path, contents := range map[string][]byte{cipherPath: data, manifestPath: manifestData, signerPath: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})} {
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	opened, err := openRecovery(context.Background(), dir, cipherPath, manifestPath, signerPath, signerFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := os.ReadFile(opened)
	if err != nil || string(plaintext) != "synthetic encrypted fixture" {
		t.Fatal("owner recovery did not preserve archive")
	}
	if _, err := openRecovery(context.Background(), dir, cipherPath, manifestPath, signerPath, fingerprint); err == nil {
		t.Fatal("untrusted signer accepted")
	}
	data[len(data)/2] ^= 1
	if err := os.WriteFile(cipherPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openRecovery(context.Background(), dir, cipherPath, manifestPath, signerPath, signerFingerprint); err == nil {
		t.Fatal("tampered archive accepted")
	}
	restored.Reset()
	if err = backup.DecryptVerified(context.Background(), bytes.NewReader(data), signed, certPath, fingerprint, keyPath, signer, signerFingerprint, dir, &restored); err == nil || restored.Len() != 0 {
		t.Fatal("modified encrypted backup accepted")
	}
}
