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
	"strings"
	"testing"
	"time"

	"garden.local/architecture/internal/backup"
)

func TestValidateStagedArchive(t *testing.T) {
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	suffix := strings.Repeat("a", 24)
	id := "backup-" + suffix
	stage := filepath.Join(state, "backup-stage-"+suffix)
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	marker, archive := filepath.Join(stage, ".session-marker"), filepath.Join(stage, "archive.tar")
	if err := os.WriteFile(marker, []byte(suffix+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateStagedArchive(state, archive, id, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if err := validateStagedArchive(state, archive, "backup-"+strings.Repeat("b", 24), os.Getuid()); err == nil {
		t.Fatal("wrong identity accepted")
	}
	if err := os.WriteFile(marker, []byte("wrong\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateStagedArchive(state, archive, id, os.Getuid()); err == nil {
		t.Fatal("wrong marker accepted")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(archive, marker); err != nil {
		t.Fatal(err)
	}
	if err := validateStagedArchive(state, archive, id, os.Getuid()); err == nil {
		t.Fatal("symlink marker accepted")
	}
}

func TestSyntheticArchiveSealingAndTamperRejection(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS system CMS integration")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	recovery, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment}
	recDER, err := x509.CreateCertificate(rand.Reader, template, template, &recovery.PublicKey, recovery)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := x509.ParseCertificate(recDER)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(recDER)
	fingerprint := hex.EncodeToString(hash[:])
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerDER, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := x509.ParseCertificate(signerDER)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	recoveryDER, err := x509.MarshalPKCS8PrivateKey(recovery)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	recPath := write("recipient.crt", "CERTIFICATE", recDER)
	recKey := write("recipient.key", "PRIVATE KEY", recoveryDER)
	signerPath := write("service.crt", "CERTIFICATE", signerDER)
	signerKey := write("service.key", "PRIVATE KEY", privateDER)
	source := filepath.Join(dir, "fixture.tar")
	if err = os.WriteFile(source, []byte("synthetic archive"), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "backups")
	if err = os.Mkdir(output, 0700); err != nil {
		t.Fatal(err)
	}
	id := "backup-1234567890abcdef12345678"
	heads := []backup.LedgerHead{{Ledger: "people", Position: 1}, {Ledger: "product", Position: 2}, {Ledger: "decision", Position: 1}}
	if err = seal(context.Background(), source, recPath, fingerprint, signerPath, signerKey, output, id, heads, now); err != nil {
		t.Fatal(err)
	}
	if err = seal(context.Background(), source, recPath, fingerprint, signerPath, signerKey, output, id, heads, now); err == nil {
		t.Fatal("backup overwritten")
	}
	ciphertext, err := os.ReadFile(filepath.Join(output, id+".cms"))
	if err != nil {
		t.Fatal(err)
	}
	manifestData, err := os.ReadFile(filepath.Join(output, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest backup.SignedManifest
	if json.Unmarshal(manifestData, &manifest) != nil {
		t.Fatal("invalid signed manifest")
	}
	signerHash := sha256.Sum256(signer.Raw)
	signerFingerprint := hex.EncodeToString(signerHash[:])
	if err = backup.Verify(bytes.NewReader(ciphertext), manifest, recipient, signer, signerFingerprint); err != nil {
		t.Fatal(err)
	}
	actualID := "backup-aaaaaaaaaaaaaaaaaaaaaaaa"
	if err = sealForTenant(context.Background(), source, recPath, fingerprint, signerPath, signerKey, output, actualID, heads, now, "garden.architecture"); err != nil {
		t.Fatal(err)
	}
	actualCipher, err := os.ReadFile(filepath.Join(output, actualID+".cms"))
	if err != nil {
		t.Fatal(err)
	}
	actualData, err := os.ReadFile(filepath.Join(output, actualID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var actualManifest backup.SignedManifest
	if json.Unmarshal(actualData, &actualManifest) != nil {
		t.Fatal("invalid operational manifest")
	}
	var actualRecovered bytes.Buffer
	if err = backup.DecryptVerifiedForTenant(context.Background(), bytes.NewReader(actualCipher), actualManifest, recPath, fingerprint, recKey, signer, signerFingerprint, dir, &actualRecovered, "garden.architecture"); err != nil || actualRecovered.String() != "synthetic archive" {
		t.Fatalf("operational recovery: %v", err)
	}
	if err = backup.Verify(bytes.NewReader(actualCipher), actualManifest, recipient, signer, signerFingerprint); err == nil {
		t.Fatal("operational archive accepted as synthetic")
	}
	if err = verifyUpgradeBackup(output, id, recPath, signerPath, heads); err != nil {
		t.Fatalf("matching backup: %v", err)
	}
	wrongHeads := append([]backup.LedgerHead(nil), heads...)
	wrongHeads[1].Position++
	if err = verifyUpgradeBackup(output, id, recPath, signerPath, wrongHeads); err == nil {
		t.Fatal("stale backup accepted for upgrade")
	}
	var recovered bytes.Buffer
	if err = backup.DecryptVerified(context.Background(), bytes.NewReader(ciphertext), manifest, recPath, fingerprint, recKey, signer, signerFingerprint, dir, &recovered); err != nil || recovered.String() != "synthetic archive" {
		t.Fatalf("recovery: %v", err)
	}
	ciphertext[len(ciphertext)/2] ^= 1
	if err = os.WriteFile(filepath.Join(output, id+".cms"), ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	if err = verifyUpgradeBackup(output, id, recPath, signerPath, heads); err == nil {
		t.Fatal("tampered backup accepted for upgrade")
	}
	recovered.Reset()
	if err = backup.DecryptVerified(context.Background(), bytes.NewReader(ciphertext), manifest, recPath, fingerprint, recKey, signer, signerFingerprint, dir, &recovered); err == nil || recovered.Len() != 0 {
		t.Fatal("tampered backup was decrypted")
	}
}
