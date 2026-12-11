package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"garden.local/architecture/internal/domain"
	"garden.local/architecture/internal/ownerbackup"
	"golang.org/x/term"
)

func protectedRead(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("protected owner material unavailable")
	}
	return os.ReadFile(path)
}
func ownerMaterial(dir string) (ownerbackup.Material, error) {
	var m ownerbackup.Material
	private, err := readKey(dir)
	if err != nil {
		return m, err
	}
	m.IssuerKey = base64.StdEncoding.EncodeToString(private)
	recovery := filepath.Join(dir, "recovery")
	info, err := os.Lstat(recovery)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return m, fmt.Errorf("protected recovery identity unavailable")
	}
	key, err := protectedRead(filepath.Join(recovery, "recovery.key"), 32768)
	if err != nil {
		return m, err
	}
	cert, err := protectedRead(filepath.Join(recovery, "recovery.crt"), 32768)
	if err != nil {
		return m, err
	}
	m.RecoveryKey = string(key)
	m.RecoveryCertificate = string(cert)
	return m, nil
}
func createOwnerBackup(dir, path, password string, now time.Time) (ownerbackup.Identity, error) {
	return createOwnerBackupForProfile(dir, path, password, now, "synthetic")
}

func createOwnerBackupForProfile(dir, path, password string, now time.Time, profile string) (ownerbackup.Identity, error) {
	var identity ownerbackup.Identity
	if !filepath.IsAbs(path) {
		return identity, fmt.Errorf("absolute backup path required")
	}
	material, err := ownerMaterial(dir)
	if err != nil {
		return identity, err
	}
	envelope, err := ownerbackup.SealForProfile(material, password, now, profile)
	if err != nil {
		return identity, err
	}
	data, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return identity, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return identity, fmt.Errorf("backup destination unavailable; prior files retained")
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return identity, err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return identity, err
	}
	if err = f.Close(); err != nil {
		return identity, err
	}
	return envelope.Header.Identity, nil
}
func openOwnerBackup(path, password string) (ownerbackup.Material, ownerbackup.Identity, error) {
	return openOwnerBackupForProfile(path, password, "synthetic")
}

func openOwnerBackupForProfile(path, password, profile string) (ownerbackup.Material, ownerbackup.Identity, error) {
	var material ownerbackup.Material
	var identity ownerbackup.Identity
	data, err := protectedRead(path, 256<<10)
	if err != nil {
		return material, identity, err
	}
	var envelope ownerbackup.Envelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&envelope); err != nil {
		return material, identity, fmt.Errorf("owner backup invalid")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return material, identity, fmt.Errorf("owner backup invalid")
	}
	return ownerbackup.OpenForProfile(envelope, password, profile)
}

// recoverOwnerBackup creates an isolated candidate under the owner home; it
// never replaces the operational owner directory or adopts a restored Ledger.
func recoverOwnerBackup(home, path, destination, password string) (ownerbackup.Identity, error) {
	return recoverOwnerBackupForProfile(home, path, destination, password, "synthetic")
}

func recoverOwnerBackupForProfile(home, path, destination, password, profile string) (ownerbackup.Identity, error) {
	var identity ownerbackup.Identity
	pattern := `^\.garden-owner-recovery-test-[0-9a-f]{24}$`
	if profile == "architecture-local" {
		pattern = `^\.garden-owner-architecture-recovery-test-[0-9a-f]{24}$`
	} else if profile != "synthetic" {
		return identity, fmt.Errorf("invalid owner recovery profile")
	}
	if !filepath.IsAbs(home) || filepath.Dir(destination) != home || !regexp.MustCompile(pattern).MatchString(filepath.Base(destination)) {
		return identity, fmt.Errorf("invalid isolated recovery destination")
	}
	material, identity, err := openOwnerBackupForProfile(path, password, profile)
	if err != nil {
		return identity, err
	}
	if err = os.Mkdir(destination, 0700); err != nil {
		return ownerbackup.Identity{}, fmt.Errorf("recovery destination unavailable; existing state retained")
	}
	recovery := filepath.Join(destination, "recovery")
	if err = os.Mkdir(recovery, 0700); err != nil {
		return ownerbackup.Identity{}, err
	}
	for _, item := range []struct{ name, value string }{{filepath.Join(destination, "issuer.key"), material.IssuerKey + "\n"}, {filepath.Join(recovery, "recovery.key"), material.RecoveryKey}, {filepath.Join(recovery, "recovery.crt"), material.RecoveryCertificate}} {
		f, e := os.OpenFile(item.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return ownerbackup.Identity{}, e
		}
		if _, e = f.WriteString(item.value); e != nil {
			f.Close()
			return ownerbackup.Identity{}, e
		}
		if e = f.Sync(); e != nil {
			f.Close()
			return ownerbackup.Identity{}, e
		}
		if e = f.Close(); e != nil {
			return ownerbackup.Identity{}, e
		}
	}
	return identity, nil
}
func promptBackupPassphrase(confirm bool) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", fmt.Errorf("owner Terminal required for private passphrase")
	}
	// Disable echo before displaying either prompt, including the interval
	// before ReadPassword itself applies terminal settings.
	prior, err := term.MakeRaw(fd)
	if err != nil {
		return "", fmt.Errorf("owner Terminal unavailable")
	}
	defer term.Restore(fd, prior)
	interrupt := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupt)
	defer close(done)
	go func() {
		select {
		case <-interrupt:
			_ = term.Restore(fd, prior)
			fmt.Fprintln(os.Stderr, "Owner backup cancelled.")
			os.Exit(1)
		case <-done:
		}
	}()
	fmt.Fprint(os.Stderr, "Backup passphrase (not echoed): ")
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	defer clear(first)
	if len(first) < 12 || len(first) > 1024 {
		return "", fmt.Errorf("backup passphrase must have 12 to 1024 bytes")
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Repeat backup passphrase (not echoed): ")
		second, e := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if e != nil {
			return "", e
		}
		defer clear(second)
		if subtle.ConstantTimeCompare(first, second) != 1 {
			return "", fmt.Errorf("backup passphrases did not match")
		}
	}
	return string(first), nil
}
func printOwnerBackupIdentity(id ownerbackup.Identity) {
	fmt.Println("Issuer public key SHA-256:", id.IssuerSHA256)
	fmt.Println("Recovery certificate SHA-256:", id.RecoverySHA256)
}

// testRestoredOwnerAuthority signs only a read request with the recovered
// candidate key. It never activates that key or changes Ledger authority.
func testRestoredOwnerAuthority(ctx context.Context, home, restoredDir, service, certPath, expectedFingerprint string, now time.Time) error {
	return testRestoredOwnerAuthorityForProfile(ctx, home, restoredDir, service, certPath, expectedFingerprint, "synthetic", now)
}

func testRestoredOwnerAuthorityForProfile(ctx context.Context, home, restoredDir, service, certPath, expectedFingerprint, profile string, now time.Time) error {
	pattern, tenant, issuer, audience := `^\.garden-owner-recovery-test-[0-9a-f]{24}$`, "garden.synthetic", "local-synthetic-issuer", "garden-local-synthetic"
	if profile == "architecture-local" {
		pattern, tenant, issuer, audience = `^\.garden-owner-architecture-recovery-test-[0-9a-f]{24}$`, "garden.architecture", "local-architecture-issuer", "garden-local-architecture"
	} else if profile != "synthetic" {
		return fmt.Errorf("invalid owner recovery profile")
	}
	if !filepath.IsAbs(home) || filepath.Dir(restoredDir) != home || !regexp.MustCompile(pattern).MatchString(filepath.Base(restoredDir)) {
		return fmt.Errorf("invalid isolated recovery directory")
	}
	certData, err := os.ReadFile(certPath)
	if err != nil || len(certData) > 65536 {
		return fmt.Errorf("service certificate unavailable")
	}
	block, rest := pem.Decode(certData)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return fmt.Errorf("invalid service certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("invalid service certificate")
	}
	digest := sha256.Sum256(cert.Raw)
	if fmt.Sprintf("%x", digest) != expectedFingerprint {
		return fmt.Errorf("service certificate fingerprint mismatch")
	}
	private, err := readKey(restoredDir)
	if err != nil {
		return err
	}
	request := adminCallRequest{Service: service, CertificateFile: certPath, Endpoint: "/v1/administration/authority", Tenant: tenant, Issuer: issuer, Audience: audience, Subject: "owner:local", Participant: "person:owner", ManagerGrant: "grant:owner-manager", RecordID: "grant:owner-manager"}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	result, err := callAdmin(ctx, private, bytes.NewReader(data), now)
	if err != nil {
		return fmt.Errorf("recovered owner authority unavailable")
	}
	var n domain.Node
	if json.Unmarshal(result, &n) != nil || n.ID != "grant:owner-manager" || n.Meta["kind"] != "authority-grant" || n.Meta["subject"] != "person:owner" || n.Meta["permission"] != "manage" || n.Meta["target_ledger"] != "product" || n.Meta["status"] != "active" {
		return fmt.Errorf("recovered owner authority conflicts")
	}
	return nil
}

// rehearseOwnerBackup performs a non-destructive owner-only backup and verifies
// the restored candidate against the current recovered governance authority.
func rehearseOwnerBackup(ctx context.Context, home, ownerDir, archive, destination, service, cert, fingerprint, password string, now time.Time) (ownerbackup.Identity, error) {
	identity, err := createOwnerBackup(ownerDir, archive, password, now)
	if err != nil {
		return ownerbackup.Identity{}, err
	}
	_, verified, err := openOwnerBackup(archive, password)
	if err != nil || verified != identity {
		return ownerbackup.Identity{}, fmt.Errorf("encrypted backup was created but verification failed; archive retained")
	}
	restored, err := recoverOwnerBackup(home, archive, destination, password)
	if err != nil || restored != identity {
		return ownerbackup.Identity{}, fmt.Errorf("encrypted backup was created but key recovery failed; partial state retained")
	}
	if err = testRestoredOwnerAuthority(ctx, home, destination, service, cert, fingerprint, now); err != nil {
		return ownerbackup.Identity{}, fmt.Errorf("backup and recovered keys were retained but authority verification failed: %w", err)
	}
	return identity, nil
}
