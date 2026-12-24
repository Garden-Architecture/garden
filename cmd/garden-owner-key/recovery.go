package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"garden.local/architecture/internal/backup"
)

// createRecoveryKey never overwrites existing owner state. The private key is
// not an issuer signing key and is not exported by this command.
func createRecoveryKey(ownerDir string, now time.Time) (string, error) {
	dir := filepath.Join(ownerDir, "recovery")
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", fmt.Errorf("recovery directory exists or is unavailable; prior state retained")
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	commonName := "garden-synthetic-recovery"
	if tenant, _, _ := ownerProfile(ownerDir); strings.HasPrefix(tenant, "garden.named.") {
		commonName = "garden-named-" + strings.TrimPrefix(tenant, "garden.named.") + "-recovery"
	}
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageKeyEncipherment, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	write := func(name, kind string, data []byte) error {
		f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		if e = pem.Encode(f, &pem.Block{Type: kind, Bytes: data}); e != nil {
			f.Close()
			return e
		}
		if e = f.Sync(); e != nil {
			f.Close()
			return e
		}
		return f.Close()
	}
	if err = write("recovery.key", "PRIVATE KEY", private); err != nil {
		return "", err
	}
	if err = write("recovery.crt", "CERTIFICATE", der); err != nil {
		return "", err
	}
	digest := sha256.Sum256(der)
	return fmt.Sprintf("%x", digest), nil
}

// openRecovery verifies an owner-pinned service signature before decrypting.
// The resulting archive is retained privately for a separate reviewed restore.
func openRecovery(ctx context.Context, ownerDir, ciphertextPath, manifestPath, signerPath, signerDigest string) (string, error) {
	return openRecoveryForTenant(ctx, ownerDir, ciphertextPath, manifestPath, signerPath, signerDigest, "garden.synthetic")
}

func openRecoveryForTenant(ctx context.Context, ownerDir, ciphertextPath, manifestPath, signerPath, signerDigest, tenant string) (string, error) {
	recoveryDir := filepath.Join(ownerDir, "recovery")
	info, err := os.Lstat(recoveryDir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", fmt.Errorf("private recovery directory unavailable")
	}
	readPublic := func(path string, max int64) ([]byte, error) {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
			return nil, fmt.Errorf("recovery input unavailable")
		}
		return os.ReadFile(path)
	}
	parseCert := func(data []byte) (*x509.Certificate, error) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, fmt.Errorf("invalid recovery certificate")
		}
		return x509.ParseCertificate(block.Bytes)
	}
	manifestData, err := readPublic(manifestPath, 1<<20)
	if err != nil {
		return "", err
	}
	var signed backup.SignedManifest
	decoder := json.NewDecoder(bytes.NewReader(manifestData))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&signed); err != nil {
		return "", fmt.Errorf("invalid recovery manifest")
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return "", fmt.Errorf("invalid recovery manifest")
	}
	signerData, err := readPublic(signerPath, 65536)
	if err != nil {
		return "", err
	}
	signer, err := parseCert(signerData)
	if err != nil {
		return "", err
	}
	recipientPath := filepath.Join(recoveryDir, "recovery.crt")
	recipientData, err := readPublic(recipientPath, 65536)
	if err != nil {
		return "", err
	}
	recipient, err := parseCert(recipientData)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(recipient.Raw)
	cipherInfo, err := os.Lstat(ciphertextPath)
	if err != nil || !cipherInfo.Mode().IsRegular() || cipherInfo.Size() <= 0 || cipherInfo.Size() > 1<<34 {
		return "", fmt.Errorf("encrypted archive unavailable")
	}
	cipher, err := os.Open(ciphertextPath)
	if err != nil {
		return "", err
	}
	defer cipher.Close()
	out, err := os.CreateTemp(recoveryDir, "archive-pending-*")
	if err != nil {
		return "", err
	}
	name := out.Name()
	defer os.Remove(name)
	defer out.Close()
	if err = backup.DecryptVerifiedForTenant(ctx, cipher, signed, recipientPath, fmt.Sprintf("%x", digest), filepath.Join(recoveryDir, "recovery.key"), signer, signerDigest, recoveryDir, out, tenant); err != nil {
		return "", err
	}
	if err = out.Sync(); err != nil {
		return "", err
	}
	if err = out.Close(); err != nil {
		return "", err
	}
	// Hard-link creation fails if the destination already exists; never replace
	// a prior recovery artifact, including after interrupted operations.
	final := filepath.Join(recoveryDir, "verified-"+filepath.Base(name)+".tar")
	if err = os.Link(name, final); err != nil {
		return "", err
	}
	return final, nil
}
